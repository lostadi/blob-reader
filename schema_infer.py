#!/usr/bin/env python3
# schema_infer.py — automated semantic inference for Apple telemetry blobs

import sqlite3, gzip, plistlib, json, struct
import subprocess, os, re
from collections import defaultdict, Counter
from pathlib import Path
import math

DB_PATH = "/Users/ustad/Library/IntelligencePlatform/Artifacts/lifeEvent/lifeEventView-fullRebuild.db"
OUT     = Path("inferred")
OUT.mkdir(exist_ok=True)

# ── known anchor codes from Apple open source / known mappings ────────────────
# These are ground-truth seeds. If a decoded blob contains a value
# co-occurring with one of these codes, we can propagate meaning.
KNOWN_ANCHORS = {
    # build version strings we already saw
    "25F80": "macOS_build_version",
    "25F71": "macOS_build_version",
    "MacBookPro18,4p": "device_model_identifier",
    # ingestor names are ground truth for their field
    "com.apple.lighthouse.IFTelemetrySELFIngestor":         "ingestor_IF_telemetry",
    "com.apple.lighthouse.BiomeSELFIngestor":               "ingestor_biome",
    "com.apple.siri.GMSSELFIngestor":                       "ingestor_siri_gms",
    "com.apple.proactive.AppleIntelligenceReportingSELFIngestor": "ingestor_apple_intelligence",
    "com.apple.lighthouse.IFTranscriptSELFIngestor":        "ingestor_IF_transcript",
}

# ── step 1: extract blobs ─────────────────────────────────────────────────────
def extract_blobs(db_path):
    conn = sqlite3.connect(db_path)
    cur  = conn.cursor()
    cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
    tables = [r[0] for r in cur.fetchall()]
    blobs  = []
    for table in tables:
        cur.execute(f"PRAGMA table_info({table})")
        cols      = cur.fetchall()
        blob_cols = [c[1] for c in cols if "BLOB" in c[2].upper() or c[2] == ""]
        all_cols  = [c[1] for c in cols]
        if not blob_cols:
            continue
        cur.execute(f"SELECT * FROM {table}")
        for row in cur.fetchall():
            d = dict(zip(all_cols, row))
            for col in blob_cols:
                val = d.get(col)
                if val and isinstance(val, bytes) and len(val) > 0:
                    blobs.append({"table": table, "col": col, "data": val,
                                  "meta": {k: v for k, v in d.items() if k != col}})
    conn.close()
    return blobs

# ── step 2: format detection with confidence scoring ─────────────────────────
def detect_format(data):
    """Returns (format_name, confidence, decompressed_data)"""
    # try decompression first
    decompressed = data
    wrapper = None
    if data[:2] == b'\x1f\x8b':
        try:
            decompressed = gzip.decompress(data)
            wrapper = "gzip"
        except: pass
    elif data[:4] == b'\x28\xb5\x2f\xfd':
        try:
            import zstd
            decompressed = zstd.decompress(data)
            wrapper = "zstd"
        except: pass

    d = decompressed
    if d[:6]  == b'bplist':          return "bplist",   1.0, d, wrapper
    if d[:5]  == b'<?xml':           return "xml_plist",1.0, d, wrapper
    if d[:1]  in (b'{', b'['):       return "json",     0.9, d, wrapper
    if d[:6]  == b'<plist':          return "xml_plist",1.0, d, wrapper

    # protobuf heuristic: score based on valid varint structure
    proto_score = _protobuf_score(d)
    if proto_score > 0.6:
        return "protobuf", proto_score, d, wrapper

    return "unknown", 0.0, d, wrapper

def _protobuf_score(data):
    """Heuristic: try to parse as protobuf varint stream, score structural validity."""
    valid, invalid = 0, 0
    i = 0
    while i < min(len(data), 256):
        if i >= len(data): break
        tag_byte = data[i]
        wire_type = tag_byte & 0x07
        if wire_type not in (0, 1, 2, 5):
            invalid += 1
            i += 1
            continue
        valid += 1
        i += 1
        # skip field value roughly
        if wire_type == 0:      # varint
            while i < len(data) and (data[i] & 0x80): i += 1
            i += 1
        elif wire_type == 1:    # 64-bit
            i += 8
        elif wire_type == 2:    # length-delimited
            if i >= len(data): break
            length = data[i] & 0x7F
            i += 1 + length
        elif wire_type == 5:    # 32-bit
            i += 4
    total = valid + invalid
    return valid / total if total > 0 else 0.0

# ── step 3: decode ────────────────────────────────────────────────────────────
def decode(data, fmt):
    if fmt == "bplist" or fmt == "xml_plist":
        try:
            return plistlib.loads(data), None
        except Exception as e:
            return None, str(e)
    if fmt == "json":
        try:
            return json.loads(data), None
        except Exception as e:
            return None, str(e)
    if fmt == "protobuf":
        try:
            r = subprocess.run(["protoc", "--decode_raw"],
                               input=data, capture_output=True, timeout=5)
            if r.returncode == 0:
                return _parse_protoc_output(r.stdout.decode(errors="replace")), None
            return None, r.stderr.decode(errors="replace")[:200]
        except FileNotFoundError:
            return None, "protoc not found (brew install protobuf)"
    return None, "unknown format"

def _parse_protoc_output(text):
    """Parse protoc --decode_raw text output into a dict of field_id → value."""
    result = {}
    for line in text.splitlines():
        line = line.strip()
        m = re.match(r'^(\d+)(?:\s*\[.*?\])?\s*:\s*(.+)$', line)
        if m:
            field_id = int(m.group(1))
            value    = m.group(2).strip().strip('"')
            if field_id in result:
                if not isinstance(result[field_id], list):
                    result[field_id] = [result[field_id]]
                result[field_id].append(value)
            else:
                result[field_id] = value
    return result

# ── step 4: semantic inference engine ────────────────────────────────────────
class SchemaInferenceEngine:
    """
    Builds a probabilistic mapping: field_id → semantic_label
    by propagating constraints across multiple decoded blobs.

    Core idea:
      - If field X always co-occurs with a KNOWN_ANCHOR value,
        X is likely that anchor's field.
      - If field X always contains values matching a type pattern
        (UUID, timestamp, build string), infer the type.
      - Cross-blob consistency: if field 3 = "MacBookPro18,4p" in 90%
        of blobs, field 3 = device_model with high confidence.
    """
    def __init__(self):
        self.field_values    = defaultdict(list)   # field_id → [values seen]
        self.field_cooccur   = defaultdict(Counter) # field_id → {other_field_id: count}
        self.anchor_hits     = defaultdict(Counter) # field_id → {anchor_label: count}
        self.type_hits       = defaultdict(Counter) # field_id → {type_name: count}
        self.blob_count      = 0

    def ingest(self, decoded, source_meta=None):
        if not isinstance(decoded, dict):
            return
        self.blob_count += 1
        field_ids = list(decoded.keys())
        for fid in field_ids:
            val = decoded[fid]
            vals = val if isinstance(val, list) else [val]
            for v in vals:
                vs = str(v)
                self.field_values[fid].append(vs)
                self._check_anchors(fid, vs)
                self._check_type_patterns(fid, vs)
            # co-occurrence
            for other in field_ids:
                if other != fid:
                    self.field_cooccur[fid][other] += 1

    def _check_anchors(self, fid, value):
        for anchor_val, label in KNOWN_ANCHORS.items():
            if anchor_val in value:
                self.anchor_hits[fid][label] += 1

    def _check_type_patterns(self, fid, value):
        # UUID pattern
        if re.match(r'^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$',
                    value, re.IGNORECASE):
            self.type_hits[fid]["uuid"] += 1
        # Unix timestamp (reasonable range 2020-2030)
        try:
            ts = int(value)
            if 1577836800 < ts < 1893456000:
                self.type_hits[fid]["unix_timestamp_seconds"] += 1
            elif 1577836800000 < ts < 1893456000000:
                self.type_hits[fid]["unix_timestamp_ms"] += 1
        except: pass
        # Build string pattern (e.g., 25F80)
        if re.match(r'^\d{2}[A-Z]\d+$', value):
            self.type_hits[fid]["macos_build_string"] += 1
        # Device model pattern
        if re.match(r'^MacBookPro\d+,\d+', value):
            self.type_hits[fid]["device_model"] += 1
        # Dotted taxonomy code
        if re.match(r'^\d+(\.\d+)+$', value) and len(value) < 40:
            self.type_hits[fid]["taxonomy_code"] += 1
        # Bundle ID pattern
        if re.match(r'^com\.\w+(\.\w+)+$', value):
            self.type_hits[fid]["bundle_id"] += 1
        # readable string heuristic
        printable = sum(1 for c in value if 32 <= ord(c) < 127)
        if len(value) > 4 and printable / len(value) > 0.85:
            self.type_hits[fid]["readable_string"] += 1

    def report(self):
        """Build a ranked inference table."""
        all_fields = set(self.field_values.keys())
        results    = {}
        for fid in all_fields:
            vals      = self.field_values[fid]
            n         = len(vals)
            unique    = list(set(vals))[:5]
            # best anchor label
            anchor    = None
            if self.anchor_hits[fid]:
                top     = self.anchor_hits[fid].most_common(1)[0]
                anchor  = (top[0], top[1] / n)
            # best type inference
            types = self.type_hits[fid].most_common(3)
            results[fid] = {
                "n_observations": n,
                "n_unique":       len(set(vals)),
                "sample_values":  unique,
                "anchor_label":   anchor,
                "inferred_types": [(t, c/n) for t, c in types],
                "always_present": n == self.blob_count,
            }
        return results

# ── step 5: detection quality signal ─────────────────────────────────────────
def decode_quality_score(decoded, fmt):
    """
    Score 0–1 for how confident we are the decode was successful.
    This is the 'automated detection that it worked' you asked about.
    """
    if decoded is None:
        return 0.0
    score = 0.0
    text  = json.dumps(decoded, default=str)
    # readable ratio
    printable = sum(1 for c in text if 32 <= ord(c) < 127)
    score += 0.3 * (printable / max(len(text), 1))
    # presence of known Apple strings
    for anchor in KNOWN_ANCHORS:
        if anchor in text:
            score += 0.15
            break
    # valid timestamp fields
    ts_matches = re.findall(r'\b1[5-9]\d{8}\b', text)
    if ts_matches:
        score += 0.15
    # non-trivial structure (more than 2 fields)
    if isinstance(decoded, dict) and len(decoded) > 2:
        score += 0.2
    # bundle IDs present
    if re.search(r'com\.apple\.\w+', text):
        score += 0.2
    return min(score, 1.0)

# ── main ──────────────────────────────────────────────────────────────────────
def main():
    print(f"=== Schema Inference Engine ===\n")
    blobs  = extract_blobs(DB_PATH)
    print(f"Extracted {len(blobs)} blobs\n")

    engine = SchemaInferenceEngine()

    for i, b in enumerate(blobs):
        fmt, conf, data, wrapper = detect_format(b["data"])
        decoded, err             = decode(data, fmt)
        quality                  = decode_quality_score(decoded, fmt)

        print(f"[{i:02d}] table={b['table']} col={b['col']}")
        print(f"      format={fmt} (conf={conf:.2f}) wrapper={wrapper}")
        print(f"      quality={quality:.2f}  err={err}")

        if decoded:
            engine.ingest(decoded, b["meta"])
            # save decoded
            out = OUT / f"blob_{i:02d}.decoded.json"
            with open(out, "w") as f:
                json.dump(decoded, f, indent=2, default=str)
            print(f"      → {out}")
        print()

    # ── emit inference report ──
    report = engine.report()
    print("\n=== INFERRED SCHEMA ===\n")
    for fid, info in sorted(report.items()):
        label = "???"
        if info["anchor_label"]:
            label = f"{info['anchor_label'][0]} (conf={info['anchor_label'][1]:.0%})"
        elif info["inferred_types"]:
            label = ", ".join(f"{t}({c:.0%})" for t,c in info["inferred_types"])

        print(f"  field {fid:>4}: {label}")
        print(f"           samples = {info['sample_values'][:3]}")
        print(f"           n={info['n_observations']}  unique={info['n_unique']}"
              f"  always_present={info['always_present']}")
        print()

    report_path = OUT / "inferred_schema.json"
    with open(report_path, "w") as f:
        json.dump(report, f, indent=2, default=str)
    print(f"Full schema → {report_path}")

if __name__ == "__main__":
    main()
