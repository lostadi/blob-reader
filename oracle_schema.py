#!/usr/bin/env python3
# oracle_schema.py — active-learning schema reconstruction via differential analysis
#
# Core algorithm: query an oracle f(x) on controlled inputs,
# diff pairs that differ in exactly one semantic dimension,
# accumulate constraints until schema is fully determined.
#
# FIXES applied (see inline FIX comments):
#   1. parse_blob: XML plist detection added — plistlib.dumps() is XML by default,
#      not binary, so every MockOracle blob was failing to parse.
#   2. MockOracle: FMT_BINARY + deterministic timestamp — non-deterministic ts
#      caused the ts field to accumulate votes for every dimension, corrupting scores.
#   3. DifferentialAnalyzer: structural field quarantine — fields that respond to
#      ALL probed dimensions (checksums, lengths, MACs) are now classified separately
#      and excluded from confidence scoring.
#   4. WALCaptureOracle: dynamic table discovery via get_blob_tables() instead of
#      hardcoded ["records", "fileUploads", "batchStatus"].
#   5. WALCaptureOracle: polling with exponential backoff instead of fixed sleep(1.5).
#   6. DB_BASE is now a directory constant; discover_databases() finds all .db files.

import sqlite3, os, time, json, subprocess, hashlib, copy, re, gzip, plistlib
from pathlib import Path
from collections import defaultdict, Counter
from dataclasses import dataclass
from typing import Any, Optional

DB_BASE = Path("/Users/ustad/Library/IntelligencePlatform")   # FIX: directory, not file
OUT     = Path("oracle_out")
OUT.mkdir(exist_ok=True)


# ─────────────────────────────────────────────────────────────────────────────
# DB DISCOVERY
# DB_BASE is a directory; we find the actual .db files inside it.
# ─────────────────────────────────────────────────────────────────────────────

def discover_databases(base: Path) -> list:
    """Recursively find all SQLite database files under base."""
    dbs = []
    for pattern in ("**/*.db", "**/*.sqlite", "**/*.sqlite3"):
        dbs.extend(base.glob(pattern))
    return sorted(set(dbs))


def get_blob_tables(db_path: Path) -> dict:
    """
    Return {table_name: [blob_column_names]} for every table in db_path
    that has BLOB or untyped columns.

    FIX: replaces hardcoded ["records", "fileUploads", "batchStatus"] in
    WALCaptureOracle — those names are not guaranteed to exist in all Biome DBs.
    """
    conn   = sqlite3.connect(str(db_path))
    cur    = conn.cursor()
    cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
    tables = [r[0] for r in cur.fetchall()]
    result = {}
    for table in tables:
        cur.execute(f"PRAGMA table_info({table})")
        cols = cur.fetchall()
        # Columns with empty type, BLOB, BINARY, or DATA in the type name
        blob_cols = [
            c[1] for c in cols
            if c[2].upper() in ("BLOB", "", "BINARY")
            or any(tok in c[2].upper() for tok in ("BLOB", "BINARY", "DATA"))
        ]
        # Fallback: well-known blob column names regardless of declared type
        if not blob_cols:
            known     = {"payload", "data", "content", "blob", "value", "rawData"}
            all_names = {c[1] for c in cols}
            blob_cols = [n for n in known if n in all_names]
        if blob_cols:
            result[table] = blob_cols
    conn.close()
    return result


# ─────────────────────────────────────────────────────────────────────────────
# SEMANTIC SPACE
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class SemanticInput:
    """
    One point in semantic space.
    Each field is an independently controllable dimension.
    """
    ingestor_type:   str           = "com.apple.siri.GMSSELFIngestor"
    device_model:    str           = "MacBookPro18,4p"
    build_version:   str           = "25F80"
    payload_content: str           = "hello"
    event_subtype:   int           = 0
    timestamp:       Optional[int] = None

    def vary(self, **kwargs) -> "SemanticInput":
        """Return a copy with specified dimensions changed."""
        d = copy.copy(self)
        for k, v in kwargs.items():
            setattr(d, k, v)
        return d


# ─────────────────────────────────────────────────────────────────────────────
# ORACLE INTERFACE
# ─────────────────────────────────────────────────────────────────────────────

class Oracle:
    """f(SemanticInput) → bytes. Abstract base."""
    def query(self, sem: SemanticInput) -> bytes:
        raise NotImplementedError

    def batch_query(self, inputs: list) -> list:
        return [self.query(x) for x in inputs]


class FrameworkOracle(Oracle):
    """
    Mode 1: call the encoding framework via a synthesis binary.

    Compile the binary in ObjC/Swift against LightHouse.framework;
    it reads a JSON SemanticInput on stdin, encodes it via the private
    API (e.g. [IFTelemetryRecord encodeWithInput:]), and writes raw
    bytes to stdout.
    """
    def __init__(self, synthesizer_binary: str):
        self.binary = synthesizer_binary

    def query(self, sem: SemanticInput) -> bytes:
        payload = json.dumps({
            "ingestor_type":   sem.ingestor_type,
            "device_model":    sem.device_model,
            "build_version":   sem.build_version,
            "payload_content": sem.payload_content,
            "event_subtype":   sem.event_subtype,
            "timestamp":       sem.timestamp or int(time.time()),
        }).encode()
        r = subprocess.run([self.binary], input=payload, capture_output=True, timeout=10)
        if r.returncode != 0:
            raise RuntimeError(f"Synthesizer failed: {r.stderr.decode()}")
        return r.stdout


class WALCaptureOracle(Oracle):
    """
    Mode 2: trigger real system behavior, capture WAL delta.

    FIX 4: blob tables discovered dynamically via get_blob_tables() instead
            of hardcoded table names.
    FIX 5: polling with exponential backoff instead of fixed time.sleep(1.5).
    """
    def __init__(self, db_path: str, trigger_fn):
        self.db_path    = str(db_path)
        self.trigger_fn = trigger_fn
        # Discover blob-bearing tables once at construction
        self._blob_tables = get_blob_tables(Path(db_path))
        if not self._blob_tables:
            raise ValueError(f"No blob tables found in {db_path}")
        print(f"  [WAL] Tracking {len(self._blob_tables)} table(s): "
              f"{list(self._blob_tables)}")

    def _snapshot_blobs(self) -> set:
        """SHA-256 hashes of all current blobs across all blob-bearing tables."""
        conn   = sqlite3.connect(self.db_path)
        cur    = conn.cursor()
        hashes = set()
        for table, cols in self._blob_tables.items():
            for col in cols:
                try:
                    cur.execute(
                        f"SELECT {col} FROM {table} WHERE {col} IS NOT NULL"
                    )
                    for (blob,) in cur.fetchall():
                        if blob and isinstance(blob, bytes):
                            hashes.add(hashlib.sha256(blob).hexdigest())
                except Exception:
                    pass
        conn.close()
        return hashes

    def _new_blobs(self, before: set) -> list:
        """Return blobs that appeared since the snapshot."""
        conn = sqlite3.connect(self.db_path)
        cur  = conn.cursor()
        new  = []
        for table, cols in self._blob_tables.items():
            for col in cols:
                try:
                    cur.execute(
                        f"SELECT {col} FROM {table} WHERE {col} IS NOT NULL"
                    )
                    for (blob,) in cur.fetchall():
                        if blob and isinstance(blob, bytes):
                            if hashlib.sha256(blob).hexdigest() not in before:
                                new.append(blob)
                except Exception:
                    pass
        conn.close()
        return new

    def _poll_for_blobs(self, before: set,
                        timeout: float = 5.0,
                        poll_start: float = 0.05) -> list:
        """
        Poll with exponential backoff until new blobs appear or timeout elapses.
        FIX 5: replaces time.sleep(1.5) — deterministic capture, not a timing gamble.
        """
        deadline = time.monotonic() + timeout
        interval = poll_start
        while time.monotonic() < deadline:
            time.sleep(interval)
            new = self._new_blobs(before)
            if new:
                return new
            interval = min(interval * 1.5, 0.5)
        return []

    def query(self, sem: SemanticInput) -> bytes:
        before = self._snapshot_blobs()
        self.trigger_fn(sem)
        new = self._poll_for_blobs(before)
        if not new:
            raise RuntimeError("No new blobs captured — trigger may have failed")
        return max(new, key=len)


# ─────────────────────────────────────────────────────────────────────────────
# BLOB PARSER
# ─────────────────────────────────────────────────────────────────────────────

def parse_blob(data: bytes) -> Optional[dict]:
    """
    Decode a blob into a field_id → value flat dict.

    FIX 1: XML plist detection added. plistlib.dumps() produces XML plist
    by default (starts with b'<?xml'), NOT binary plist (b'bplist').
    The missing XML branch caused every MockOracle blob to return None,
    producing the '[diff] parse failed' output for every observation.

    Format probe order: gzip → zstd → binary plist → XML plist → JSON → protobuf
    """
    # ── unwrap compression ──────────────────────────────────────────────────
    if data[:2] == b'\x1f\x8b':
        try:
            data = gzip.decompress(data)
        except Exception:
            pass
    elif data[:4] == b'\x28\xb5\x2f\xfd':
        try:
            import zstd
            data = zstd.decompress(data)
        except (ImportError, Exception):
            pass

    # ── binary plist ────────────────────────────────────────────────────────
    if data[:6] == b'bplist':
        try:
            return _flatten(plistlib.loads(data))
        except Exception:
            pass

    # ── XML plist ───────────────────────────────────────────────────────────
    # FIX 1: this branch was missing. plistlib.dumps() default is FMT_XML,
    # so MockOracle blobs start with b'<?xml', not b'bplist'.
    if data[:5] == b'<?xml' or data[:6] == b'<plist':
        try:
            return _flatten(plistlib.loads(data))
        except Exception:
            pass

    # ── JSON ────────────────────────────────────────────────────────────────
    if data[:1] in (b'{', b'['):
        try:
            return _flatten(json.loads(data))
        except Exception:
            pass

    # ── protobuf (requires protoc on PATH) ──────────────────────────────────
    try:
        r = subprocess.run(
            ["protoc", "--decode_raw"],
            input=data, capture_output=True, timeout=5
        )
        if r.returncode == 0:
            return _parse_proto_raw(r.stdout.decode(errors="replace"))
    except FileNotFoundError:
        pass

    return None


def _flatten(obj, prefix: str = "") -> dict:
    """Flatten nested dict/list into dotted-key → leaf-value pairs."""
    result = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            result.update(_flatten(v, key))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            result.update(_flatten(v, f"{prefix}[{i}]"))
    else:
        result[prefix] = obj
    return result


def _parse_proto_raw(text: str) -> dict:
    result = {}
    for line in text.splitlines():
        line = line.strip()
        m = re.match(r'^(\d+)\s*:\s*(.+)$', line)
        if m:
            fid = int(m.group(1))
            val = m.group(2).strip().strip('"')
            if fid in result:
                if not isinstance(result[fid], list):
                    result[fid] = [result[fid]]
                result[fid].append(val)
            else:
                result[fid] = val
    return {str(k): v for k, v in result.items()}


# ─────────────────────────────────────────────────────────────────────────────
# DIFFERENTIAL ANALYZER
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class Constraint:
    """
    A single differential observation:
      when semantic dimension D changed by ΔD,
      blob fields {F1, F2} changed and no others changed
      → {F1, F2} encode dimension D
    """
    semantic_dim:     str
    delta_value:      Any
    changed_fields:   set
    unchanged_fields: set
    confidence:       float   # 1 / |changed_fields|


class DifferentialAnalyzer:
    def __init__(self):
        self.field_votes  = defaultdict(Counter)
        self.field_values = defaultdict(lambda: defaultdict(list))
        self.constraints  = []
        self.confirmed    = {}    # fid → {dimension, confidence, votes}
        self.structural   = {}    # FIX 3: fid → {reason, likely} for checksum/CRC/MAC fields
        self._probed_dims = set() # FIX 3: track which dims have actually been probed

    def observe(self,
                sem_base:    SemanticInput,
                blob_base:   bytes,
                sem_varied:  SemanticInput,
                blob_varied: bytes):
        """Core differential observation: one oracle query pair."""
        changed_dims = {
            dim: (getattr(sem_base, dim), getattr(sem_varied, dim))
            for dim in SemanticInput.__dataclass_fields__
            if getattr(sem_base, dim) != getattr(sem_varied, dim)
        }
        if not changed_dims:
            return

        parsed_base   = parse_blob(blob_base)
        parsed_varied = parse_blob(blob_varied)

        if parsed_base is None or parsed_varied is None:
            which = "base" if parsed_base is None else "varied"
            print(f"  [diff] parse failed on {which} blob")
            return

        all_fields     = set(parsed_base) | set(parsed_varied)
        changed_fields = set()
        stable_fields  = set()

        for fid in all_fields:
            v1 = str(parsed_base.get(fid,   "__MISSING__"))
            v2 = str(parsed_varied.get(fid, "__MISSING__"))
            (changed_fields if v1 != v2 else stable_fields).add(fid)

        confidence = 1.0 / max(len(changed_fields), 1)

        for dim, (v_from, v_to) in changed_dims.items():
            self._probed_dims.add(dim)   # FIX 3: track probed dimensions
            self.constraints.append(Constraint(
                semantic_dim     = dim,
                delta_value      = v_to,
                changed_fields   = changed_fields,
                unchanged_fields = stable_fields,
                confidence       = confidence,
            ))
            for fid in changed_fields:
                self.field_votes[fid][dim]  += confidence
                self.field_values[fid][dim].append(str(v_to))

        self._update_confirmed()
        self._print_constraint(changed_dims, changed_fields, confidence)

    def _update_confirmed(self):
        """
        Classify each field as:
          structural — responds to ALL probed dimensions (checksum / length / MAC)
          confirmed  — responds almost exclusively to ONE dimension (>85% votes)
          ambiguous  — everything else

        FIX 3: structural detection was absent. Without it, checksum/CRC fields
        accumulate votes for every dimension, pulling confidence toward 1/N for
        each and permanently occupying the 'ambiguous' category as noisy waste.
        Quarantining them keeps the vote space clean for semantic fields.
        """
        for fid, votes in self.field_votes.items():
            if fid in self.structural:
                continue   # already classified, skip

            total     = sum(votes.values())
            dims_seen = {d for d, c in votes.items() if c > 0}

            # Structural: has votes from every dimension we've probed so far.
            # Require at least 2 probed dims to avoid false positives early on.
            if len(self._probed_dims) >= 2 and dims_seen >= self._probed_dims:
                self.structural[fid] = {
                    "reason": "responds_to_all_probed_dimensions",
                    "likely": "checksum_or_length_or_mac",
                }
                # Remove from confirmed if it was previously misclassified
                self.confirmed.pop(fid, None)
                continue

            top = votes.most_common(1)[0]
            if top[1] / total > 0.85 and top[1] >= 2:
                self.confirmed[fid] = {
                    "dimension":  top[0],
                    "confidence": top[1] / total,
                    "votes":      top[1],
                }

    def _print_constraint(self, changed_dims, changed_fields, conf):
        dims_str   = ", ".join(
            f"{d}: {v[0]!r}→{v[1]!r}" for d, v in changed_dims.items()
        )
        fields_str = ", ".join(str(f) for f in sorted(changed_fields))
        star       = "★" if conf == 1.0 else " "
        print(f"  {star} Δ[{dims_str}] → fields [{fields_str}]  (conf={conf:.2f})")

    def schema(self) -> dict:
        """Inferred schema sorted by confidence, with structural flags exposed."""
        result = {}
        for fid, votes in self.field_votes.items():
            total = sum(votes.values())
            top   = votes.most_common(3)
            result[fid] = {
                "best_label":    top[0][0],
                "confidence":    top[0][1] / total,
                "all_votes":     {k: v / total for k, v in top},
                "sample_values": {
                    dim: list(set(vals))[:4]
                    for dim, vals in self.field_values[fid].items()
                },
                "confirmed":  fid in self.confirmed,
                "structural": fid in self.structural,  # FIX 3: expose in output
            }
        return dict(sorted(result.items(), key=lambda x: -x[1]["confidence"]))


# ─────────────────────────────────────────────────────────────────────────────
# ACTIVE LEARNING CONTROLLER
# ─────────────────────────────────────────────────────────────────────────────

class ActiveLearner:
    """
    Decides which oracle query pairs to issue.

    Phase 1 — one-hot probing: vary one dim, hold all others fixed.
    Phase 2 — targeted disambiguation: resolve low-confidence semantic fields.
    Phase 3 — validation: stress-test confirmed mappings with extreme values.
    """
    def __init__(self, oracle: Oracle, analyzer: DifferentialAnalyzer):
        self.oracle   = oracle
        self.analyzer = analyzer

    def phase_one(self, base: SemanticInput, variations: dict):
        """
        One-hot probing. variations: {dim_name: [val1, val2, ...]}.
        Maximum isolation — any blob change is ONLY from the varied dimension.
        """
        print("\n=== Phase 1: One-hot probing ===")
        blob_base = self.oracle.query(base)
        print(f"  Base blob: {len(blob_base)}B  hash={hashlib.md5(blob_base).hexdigest()[:8]}")

        for dim, values in variations.items():
            print(f"\n  Probing dimension: {dim}")
            for val in values:
                varied      = base.vary(**{dim: val})
                blob_varied = self.oracle.query(varied)
                self.analyzer.observe(base, blob_base, varied, blob_varied)

    def phase_two(self, base: SemanticInput, n_rounds: int = 20):
        """
        Targeted disambiguation: find low-confidence fields and probe harder.
        FIX 3: structural fields are explicitly skipped — they can't be resolved
        by more probing, they're just structural.
        """
        print("\n=== Phase 2: Targeted disambiguation ===")
        schema    = self.analyzer.schema()
        ambiguous = {
            fid: info for fid, info in schema.items()
            if info["confidence"] < 0.8
            and not info["confirmed"]
            and not info["structural"]   # FIX 3: don't waste probes on structural fields
        }
        print(f"  {len(ambiguous)} ambiguous semantic fields remaining")

        base_blob = self.oracle.query(base)
        for fid, info in list(ambiguous.items())[:n_rounds]:
            candidates = list(info["all_votes"].keys())
            if len(candidates) < 2:
                continue
            print(f"  Resolving field {fid}: candidates = {candidates}")
            for dim in candidates:
                for val in self._diverse_values(dim)[:3]:
                    varied      = base.vary(**{dim: val})
                    blob_varied = self.oracle.query(varied)
                    self.analyzer.observe(base, base_blob, varied, blob_varied)

    def _diverse_values(self, dim: str) -> list:
        return {
            "ingestor_type": [
                "com.apple.lighthouse.IFTranscriptSELFIngestor",
                "com.apple.lighthouse.BiomeSELFIngestor",
                "com.apple.proactive.AppleIntelligenceReportingSELFIngestor",
            ],
            "payload_content": ["A", "A" * 100, "A" * 1000,
                                 "test_unique_string_xyz_42", "aaaa", "zzzz"],
            "event_subtype":  [0, 1, 2, 5, 10, 100, 255],
            "build_version":  ["25F80", "25F71", "24G93", "23H420"],
            "device_model":   ["MacBookPro18,4p", "MacBookAir10,1", "iPhone16,1"],
            "timestamp":      [1700000000, 1710000000, 1720000000],
        }.get(dim, ["test_a", "test_b", "test_c"])

    def phase_three(self, base: SemanticInput):
        """
        Validation: stress-test confirmed mappings.
        A single counterexample (field stable when dim changes) invalidates
        the mapping.
        """
        print("\n=== Phase 3: Validation ===")
        confirmed = self.analyzer.confirmed
        print(f"  Validating {len(confirmed)} confirmed mappings")

        base_blob = self.oracle.query(base)
        for fid, info in confirmed.items():
            dim    = info["dimension"]
            values = self._diverse_values(dim)
            stable = True
            for val in values[:5]:
                if str(val) == str(getattr(base, dim)):
                    continue  # skip identity probe
                varied      = base.vary(**{dim: val})
                blob_varied = self.oracle.query(varied)
                parsed_base   = parse_blob(base_blob)   or {}
                parsed_varied = parse_blob(blob_varied) or {}
                v1 = str(parsed_base.get(fid,   "__MISSING__"))
                v2 = str(parsed_varied.get(fid, "__MISSING__"))
                if v1 == v2:
                    print(f"  ✗ INVALID: field {fid!r} did not change when {dim}={val!r}")
                    stable = False
                    break
            if stable:
                print(f"  ✓ VALID: field {fid!r} → {dim}")


# ─────────────────────────────────────────────────────────────────────────────
# QUALITY ORACLE
# ─────────────────────────────────────────────────────────────────────────────

def decode_quality(blob: bytes, known_input: Optional[SemanticInput] = None) -> float:
    """
    Score 0–1 for decode confidence.
    With known_input (synthesis mode): exact match on known values.
    Without: statistical heuristics.
    """
    parsed = parse_blob(blob)
    if parsed is None:
        return 0.0

    text = json.dumps(parsed, default=str)

    if known_input is not None:
        checks = [
            known_input.ingestor_type,
            known_input.device_model,
            known_input.build_version,
            known_input.payload_content,
        ]
        return sum(1 for v in checks if str(v) in text) / len(checks)

    score     = 0.0
    printable = sum(1 for c in text if 32 <= ord(c) < 127)
    score += 0.3 * (printable / max(len(text), 1))
    if "com.apple"  in text: score += 0.2
    if "MacBookPro" in text: score += 0.2
    if len(parsed) > 2:      score += 0.2
    if re.search(r'\b1[5-9]\d{8}\b', text): score += 0.1
    return min(score, 1.0)


# ─────────────────────────────────────────────────────────────────────────────
# REAL ORACLE — BIOME TRIGGER FUNCTIONS
# ─────────────────────────────────────────────────────────────────────────────
#
# These drive macOS system interactions via AppleScript/osascript to cause
# the IntelligencePlatform daemon to write new records into the target DB.
#
# PREREQUISITES
# ─────────────────────────────────────────────────────────────────────────────
# 1. System Settings → Privacy & Security → Accessibility → add Terminal
#    (or whichever app runs this script)
# 2. System Settings → Siri & Spotlight → enable "Listen for" or keyboard
#    shortcut  (needed for _siri_query)
# 3. System Settings → Apple Intelligence → enable Apple Intelligence
#    (needed for _writing_tools_trigger)
#
# CONTROLLABILITY MAP
# ─────────────────────────────────────────────────────────────────────────────
# SemanticInput field  │ controllable  │ notes
# ─────────────────────┼───────────────┼──────────────────────────────────────
# ingestor_type        │ ✓ indirect    │ controlled by which feature you invoke
# payload_content      │ ✓ direct      │ the phrase/text sent to the feature
# event_subtype        │ ~ partial     │ hard to isolate; omit from phase_one
# device_model         │ ✗ fixed       │ set per machine; do NOT probe
# build_version        │ ✗ fixed       │ set per OS install; do NOT probe
# timestamp            │ ✗ always live │ auto-classified as structural; ignore
#
# Implication for phase_one: only vary ingestor_type and payload_content.
# device_model, build_version will show zero differential (no votes) which
# is correct — they'll just be absent from the reconstructed schema.
# timestamp will be present in changed_fields on every probe and will be
# correctly quarantined as structural by DifferentialAnalyzer.


def _escape_applescript(s: str) -> str:
    """Escape a string for safe embedding in an AppleScript double-quote context."""
    return (s.replace("\\", "\\\\")
             .replace('"',  '\\"')
             .replace("\n", " ")
             .replace("\r", " ")
             .replace("\t", " "))


def _run_osa(script: str, timeout: float = 25.0) -> bool:
    """Execute an AppleScript snippet, return True on success."""
    r = subprocess.run(["osascript", "-e", script],
                       capture_output=True, timeout=timeout)
    if r.returncode != 0:
        err = r.stderr.decode(errors="replace").strip()
        if err:
            print(f"    [osascript] {err[:120]}")
    return r.returncode == 0


# ── Siri query ───────────────────────────────────────────────────────────────

def _siri_query(phrase: str, verbose: bool = True):
    """
    Activate Siri, type the phrase, press Return, wait for response, dismiss.

    Generates records via:
      com.apple.siri.GMSSELFIngestor          (NLU / intent graph)
      com.apple.lighthouse.IFTranscriptSELFIngestor  (speech transcript path)

    Each unique phrase produces a distinct blob — the same phrase twice may
    deduplicate and cause WALCaptureOracle to see zero new blobs; vary phrases.
    """
    if verbose:
        print(f"    [siri] {phrase!r}")
    safe = _escape_applescript(phrase[:200])
    _run_osa(f"""
tell application "Siri" to activate
delay 2.0
tell application "System Events"
    keystroke "{safe}"
    delay 0.4
    key code 36
end tell
delay 3.5
tell application "Siri" to quit
delay 0.3
""")


# ── Spotlight / Proactive search ─────────────────────────────────────────────

def _spotlight_search(query: str, verbose: bool = True):
    """
    Open Spotlight, enter query, pause (lets Proactive write suggestions), dismiss.

    Generates records via:
      com.apple.lighthouse.BiomeSELFIngestor   (search/proactive context)

    Tip: short, noun-like queries ("jazz music", "airport") produce richer
    Proactive signals than question-phrased queries.
    """
    if verbose:
        print(f"    [spotlight] {query!r}")
    safe = _escape_applescript(query[:100])
    _run_osa(f"""
tell application "System Events"
    keystroke " " using command down
end tell
delay 1.2
tell application "System Events"
    keystroke "{safe}"
    delay 2.0
    key code 53
end tell
delay 0.3
""")


# ── Apple Intelligence Writing Tools ─────────────────────────────────────────

def _writing_tools_trigger(text: str, verbose: bool = True):
    """
    Open TextEdit, insert text, select all, invoke Writing Tools → Proofread.
    After a brief pause, close the document without saving.

    Generates records via:
      com.apple.lighthouse.IFTelemetrySELFIngestor
      com.apple.proactive.AppleIntelligenceReportingSELFIngestor

    Requires: Apple Intelligence enabled (macOS 15.1+, supported hardware).
    The Edit → Writing Tools menu may be absent on unsupported machines;
    fall back to _siri_query in that case.
    """
    if verbose:
        print(f"    [writing_tools] {text[:60]!r}...")
    safe = _escape_applescript(text[:800])
    # Strategy: TextEdit → new doc → paste → Select All → Writing Tools → Proofread
    # Edit menu path on macOS 15: Edit > Writing Tools > Proofread
    success = _run_osa(f"""
tell application "TextEdit"
    activate
    make new document
    set text of front document to "{safe}"
end tell
delay 0.6
tell application "System Events"
    tell process "TextEdit"
        set frontmost to true
        keystroke "a" using command down
        delay 0.3
        -- Edit → Writing Tools → Proofread
        click menu item "Writing Tools" of menu "Edit" of menu bar 1
        delay 0.5
        click menu item "Proofread" of menu 1 of menu item "Writing Tools" of menu "Edit" of menu bar 1
    end tell
end tell
delay 4.0
tell application "System Events"
    key code 53
end tell
delay 0.3
tell application "TextEdit"
    close front document saving no
end tell
""")
    if not success:
        # Writing Tools menu may not exist — fall back to just activating TextEdit
        # with the text, which still may log an IFTelemetry event for document open
        if verbose:
            print("    [writing_tools] menu not found, using TextEdit-open fallback")
        _run_osa(f"""
tell application "TextEdit"
    activate
    make new document
    set text of front document to "{safe}"
end tell
delay 2.0
tell application "TextEdit"
    close front document saving no
end tell
""")


# ── Notification Center summary ───────────────────────────────────────────────

def _notification_summary(verbose: bool = True):
    """
    Open Notification Center and pause, triggering any pending notification
    summary generation.

    Generates records via:
      com.apple.proactive.AppleIntelligenceReportingSELFIngestor
      com.apple.lighthouse.IFTelemetrySELFIngestor  (summary path)

    Less deterministic than Siri/Spotlight — use as a secondary trigger.
    """
    if verbose:
        print("    [notif_center]")
    _run_osa("""
tell application "System Events"
    key code 56 using {option down, command down}
end tell
delay 2.0
tell application "System Events"
    key code 53
end tell
delay 0.3
""")


# ── Trigger factory ───────────────────────────────────────────────────────────

def make_biome_trigger(verbose: bool = True):
    """
    Return a trigger_fn for WALCaptureOracle that maps SemanticInput.ingestor_type
    to the appropriate macOS interaction.

    Usage:
        trigger = make_biome_trigger(verbose=True)
        oracle  = WALCaptureOracle(db_path, trigger)

    The dispatch table:
        ingestor substring         → trigger function
        ─────────────────────────────────────────────
        "GMSSELFIngestor"          → _siri_query
        "IFTranscriptSELFIngestor" → _siri_query  (transcript path)
        "IFTelemetrySELFIngestor"  → _writing_tools_trigger
        "AppleIntelligenceRep…"    → _writing_tools_trigger
        "BiomeSELFIngestor"        → _spotlight_search
        (fallback)                 → _siri_query
    """
    def trigger(sem: SemanticInput):
        itype  = sem.ingestor_type
        phrase = sem.payload_content

        if "GMSSELFIngestor" in itype or "IFTranscript" in itype:
            _siri_query(phrase, verbose=verbose)

        elif "IFTelemetry" in itype or "AppleIntelligenceReport" in itype:
            _writing_tools_trigger(phrase, verbose=verbose)

        elif "Biome" in itype:
            _spotlight_search(phrase, verbose=verbose)

        else:
            # Unknown ingestor — Siri is the safest general-purpose trigger
            if verbose:
                print(f"    [trigger] unknown ingestor {itype!r}, using Siri fallback")
            _siri_query(phrase, verbose=verbose)

    return trigger


# ── Mock oracle (kept for pipeline validation without a live DB) ──────────────

class MockOracle(Oracle):
    """
    Synthetic f(SemanticInput) → binary plist blob.
    Use when DB_BASE is not found or for offline pipeline testing.

    Field layout:
      "ingestor" → ingestor_type   "device" → device_model
      "build"    → build_version   "content" → payload_content
      "subtype"  → event_subtype   "ts"      → timestamp (deterministic)
    """
    def query(self, sem: SemanticInput) -> bytes:
        d = {
            "ingestor": sem.ingestor_type,
            "device":   sem.device_model,
            "build":    sem.build_version,
            "content":  sem.payload_content,
            "subtype":  sem.event_subtype,
            "ts":       sem.timestamp if sem.timestamp is not None else 1699000000,
        }
        return plistlib.dumps(d, fmt=plistlib.FMT_BINARY)


# ─────────────────────────────────────────────────────────────────────────────
# SCHEMA OUTPUT HELPER
# ─────────────────────────────────────────────────────────────────────────────

def emit_schema(analyzer: DifferentialAnalyzer):
    schema = analyzer.schema()
    print("\n=== RECONSTRUCTED SCHEMA ===\n")
    for fid, info in schema.items():
        conf = info["confidence"]
        bar  = "█" * int(conf * 20)
        if info["structural"]:
            tag = "⚙  STRUCTURAL (checksum/length/MAC)"
        elif info["confirmed"]:
            tag = "✓  CONFIRMED"
        else:
            tag = f"?  ({conf:.0%} — ambiguous)"
        print(f"  field {str(fid):>20}  [{bar:<20}]  {conf:.0%}  {info['best_label']}  {tag}")
        if not info["structural"]:
            for dim, vals in info["sample_values"].items():
                print(f"  {'':20}  samples({dim}): {vals}")
        print()

    if analyzer.structural:
        print("=== STRUCTURAL FIELDS (quarantined) ===\n")
        for fid, sinfo in analyzer.structural.items():
            print(f"  {str(fid):>20}: {sinfo['likely']}  ({sinfo['reason']})")
        print()

    path = OUT / "reconstructed_schema.json"
    with open(path, "w") as f:
        json.dump({
            "schema":     schema,
            "structural": analyzer.structural,
            "confirmed":  analyzer.confirmed,
        }, f, indent=2, default=str)
    print(f"Schema → {path}")
    return schema


# ─────────────────────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────────────────────

def main():
    print("=== Oracle-Based Schema Reconstruction ===\n")

    # ── Discover databases ────────────────────────────────────────────────────
    target_db = None
    if DB_BASE.exists():
        dbs = discover_databases(DB_BASE)
        print(f"Discovered {len(dbs)} database(s) under {DB_BASE}:")
        for db in dbs:
            tables = get_blob_tables(db)
            n_cols = sum(len(v) for v in tables.values())
            print(f"  {db.name:<50}  {len(tables)} blob tables, {n_cols} cols")

        # Prefer lifeEventView-fullRebuild (richest schema) over other DBs
        preference = ["lifeEventView-fullRebuild", "lifeEventView", "lifeEvent"]
        for name in preference:
            for db in dbs:
                if name in db.stem:
                    target_db = db
                    break
            if target_db:
                break
        if target_db is None and dbs:
            target_db = dbs[0]   # fall back to first found
        print()
    else:
        print(f"[warn] {DB_BASE} not found\n")

    # ── Configure oracle ──────────────────────────────────────────────────────
    if target_db is not None:
        # ── REAL ORACLE PATH ─────────────────────────────────────────────────
        print(f"Using real oracle → {target_db.name}")
        print("Accessibility permission required: System Settings → Privacy &")
        print("Security → Accessibility → enable Terminal (or your Python env)\n")

        trigger = make_biome_trigger(verbose=True)
        oracle  = WALCaptureOracle(target_db, trigger)

        base = SemanticInput(
            ingestor_type   = "com.apple.siri.GMSSELFIngestor",
            # device_model and build_version: set to your machine values
            # but DO NOT include them in variations below — they can't change
            device_model    = "MacBookPro18,4p",
            build_version   = "25F80",
            payload_content = "set an alarm for 7am tomorrow",
            event_subtype   = 0,
        )

        # Real-mode variations:
        #   ✓ ingestor_type — controlled via different system features
        #   ✓ payload_content — controlled via phrase/text content
        #   ✗ device_model, build_version — fixed per machine; skip
        #   ✗ timestamp — always live; auto-classified as structural; skip
        #   ~ event_subtype — hard to isolate; omit for now
        #
        # Each oracle query involves a real system interaction (~4–8 seconds).
        # Phase 1 with 9 variations ≈ 50–90 seconds of wall-clock time.
        real_variations = {
            "ingestor_type": [
                # Triggers Writing Tools → IFTelemetry + AppleIntelligenceReporting
                "com.apple.lighthouse.IFTelemetrySELFIngestor",
                # Triggers Spotlight → BiomeSELFIngestor
                "com.apple.lighthouse.BiomeSELFIngestor",
                # Triggers Siri on transcript path → IFTranscriptSELFIngestor
                "com.apple.lighthouse.IFTranscriptSELFIngestor",
            ],
            "payload_content": [
                # Semantically distinct Siri-style queries — each should produce
                # a different blob even for the same ingestor
                "what is the weather in Raleigh today",
                "remind me to take my medication at 8pm",
                "who is the president of France",
                "play relaxing piano music",
                "navigate home",
            ],
        }

        analyzer = DifferentialAnalyzer()
        learner  = ActiveLearner(oracle, analyzer)

        t0 = time.monotonic()
        learner.phase_one(base, real_variations)
        learner.phase_two(base, n_rounds=8)
        learner.phase_three(base)
        print(f"\nTotal wall-clock time: {time.monotonic() - t0:.1f}s")

    else:
        # ── MOCK ORACLE PATH — pipeline validation without a live DB ─────────
        print("Falling back to MockOracle (no live DB found)\n")

        oracle = MockOracle()

        base = SemanticInput(
            ingestor_type   = "com.apple.siri.GMSSELFIngestor",
            device_model    = "MacBookPro18,4p",
            build_version   = "25F80",
            payload_content = "hello",
            event_subtype   = 0,
        )

        # Mock can vary all dimensions (including fixed-in-reality ones)
        mock_variations = {
            "ingestor_type": [
                "com.apple.lighthouse.IFTranscriptSELFIngestor",
                "com.apple.lighthouse.BiomeSELFIngestor",
                "com.apple.proactive.AppleIntelligenceReportingSELFIngestor",
            ],
            "device_model":    ["MacBookAir10,1", "iPhone16,1"],
            "build_version":   ["25F71", "24G93"],
            "payload_content": ["world", "X" * 50, "unique_test_9182"],
            "event_subtype":   [1, 5, 100],
            "timestamp":       [1710000000, 1720000000],
        }

        analyzer = DifferentialAnalyzer()
        learner  = ActiveLearner(oracle, analyzer)

        learner.phase_one(base, mock_variations)
        learner.phase_two(base, n_rounds=10)
        learner.phase_three(base)

    emit_schema(analyzer)


if __name__ == "__main__":
    main()
