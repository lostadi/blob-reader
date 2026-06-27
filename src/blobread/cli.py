from __future__ import annotations

import argparse
import bz2
import csv
import gzip
import json
import plistlib
import re
import sqlite3
import subprocess
import sys
import zlib
from collections import Counter, defaultdict
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any

# Optional zstd support — imported once at module load time
try:
    import zstd as _zstd  # type: ignore[import]
    _HAS_ZSTD = True
except ImportError:
    _zstd = None     # type: ignore[assignment]
    _HAS_ZSTD = False


PRINTABLE = set(range(32, 127)) | {9, 10, 13}

SQLITE_MAGIC = b"SQLite format 3\x00"

# ── Known Apple telemetry anchor values (ground-truth seeds from schema_infer.py) ──
KNOWN_ANCHORS: dict[str, str] = {
    "25F80":                  "macOS_build_version",
    "25F71":                  "macOS_build_version",
    "MacBookPro18,4p":        "device_model_identifier",
    "com.apple.lighthouse.IFTelemetrySELFIngestor":              "ingestor_IF_telemetry",
    "com.apple.lighthouse.BiomeSELFIngestor":                    "ingestor_biome",
    "com.apple.siri.GMSSELFIngestor":                            "ingestor_siri_gms",
    "com.apple.proactive.AppleIntelligenceReportingSELFIngestor": "ingestor_apple_intelligence",
    "com.apple.lighthouse.IFTranscriptSELFIngestor":             "ingestor_IF_transcript",
}

# ── Unix timestamp range constants (2020-01-01 .. 2030-01-01) ──────────────
_TS_S_MIN  = 1_577_836_800       # 2020-01-01 00:00:00 UTC in seconds
_TS_S_MAX  = 1_893_456_000       # 2030-01-01 00:00:00 UTC in seconds
_TS_MS_MIN = _TS_S_MIN * 1_000   # same range in milliseconds
_TS_MS_MAX = _TS_S_MAX * 1_000

# Maximum bytes passed to protoc to prevent DoS on maliciously crafted inputs
_PROTOC_MAX_BYTES = 1 * 1024 * 1024   # 1 MiB
_RE_UUID       = re.compile(
    r'^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$', re.I
)
_RE_BUILD_STR  = re.compile(r'^\d{2}[A-Z]\d+$')
_RE_DEVICE_MDL = re.compile(r'^Mac[A-Za-z]+\d+,\d+')
_RE_TAXONOMY   = re.compile(r'^\d+(\.\d+)+$')
_RE_BUNDLE_ID  = re.compile(r'^com\.\w+(\.\w+)+$')


@dataclass
class Finding:
    kind: str
    offset: int
    path: str
    note: str = ""


def safe_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("_") or "blob"


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", errors="replace")


def write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


# ─────────────────────────────────────────────────────────────────────────────
# SEMANTIC TYPE HELPERS  (from schema_infer.py)
# ─────────────────────────────────────────────────────────────────────────────

def _infer_type(value: str) -> str | None:
    """Return a semantic type label for a string value, or None."""
    if _RE_UUID.match(value):
        return "uuid"
    if _RE_BUILD_STR.match(value):
        return "macos_build_string"
    if _RE_DEVICE_MDL.match(value):
        return "device_model"
    if _RE_TAXONOMY.match(value) and len(value) < 40:
        return "taxonomy_code"
    if _RE_BUNDLE_ID.match(value):
        return "bundle_id"
    try:
        ts = int(value)
        if _TS_S_MIN <= ts <= _TS_S_MAX:
            return "unix_timestamp_s"
        if _TS_MS_MIN <= ts <= _TS_MS_MAX:
            return "unix_timestamp_ms"
    except (ValueError, TypeError):
        pass
    return None


def _anchor_label(value: str) -> str | None:
    """Return a known-anchor label if value matches any KNOWN_ANCHORS entry."""
    for anchor, label in KNOWN_ANCHORS.items():
        if anchor in value:
            return label
    return None


# ─────────────────────────────────────────────────────────────────────────────
# PROTOBUF HELPERS  (from schema_infer.py + oracle_schema.py)
# ─────────────────────────────────────────────────────────────────────────────

def _protobuf_score(data: bytes) -> float:
    """
    Heuristic: parse the first 256 bytes as a protobuf varint stream and
    return the fraction of structurally valid wire-type tags.
    """
    valid = invalid = 0
    i = 0
    limit = min(len(data), 256)
    while i < limit:
        wire_type = data[i] & 0x07
        if wire_type not in (0, 1, 2, 5):
            invalid += 1
            i += 1
            continue
        valid += 1
        i += 1
        if wire_type == 0:      # varint — advance past continuation bytes + value byte
            while i < len(data) and (data[i] & 0x80):
                i += 1
            if i < len(data):   # consume the final non-continuation byte
                i += 1
        elif wire_type == 1:    # 64-bit
            i += 8
        elif wire_type == 2:    # length-delimited
            if i >= len(data):
                break
            length = data[i] & 0x7F
            i += 1 + length
        elif wire_type == 5:    # 32-bit
            i += 4
    total = valid + invalid
    return valid / total if total else 0.0


def _read_varint(data: bytes, pos: int) -> tuple[int, int]:
    """
    Read a base-128 varint from *data* starting at *pos*.
    Returns (value, new_pos).  Raises ValueError on truncation or overflow.
    """
    result = 0
    shift = 0
    while pos < len(data):
        b = data[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift >= 64:
            raise ValueError("varint overflow")
    raise ValueError("truncated varint")


def _decode_protobuf_pure(data: bytes, depth: int = 0) -> dict:
    """
    Pure-Python equivalent of ``protoc --decode_raw``.

    Parses a binary protobuf message without any external tools and returns a
    dict keyed by str(field_number).  Repeated fields are represented as lists.
    Length-delimited payloads are recursively decoded as nested messages only
    when the recursive parse *consumes all bytes* of the payload (i.e. the
    payload is not just accidentally valid at the start); otherwise they are
    decoded as UTF-8 strings (with errors="replace").  Recursion is capped at
    depth 10 to guard against pathological inputs.
    """
    result: dict = {}
    pos = 0

    while pos < len(data):
        # Read field tag (field_number << 3 | wire_type)
        try:
            tag, pos = _read_varint(data, pos)
        except ValueError:
            break

        field_number = tag >> 3
        wire_type = tag & 0x07

        if field_number == 0:
            break

        try:
            if wire_type == 0:          # varint
                raw_val, pos = _read_varint(data, pos)
                value: Any = raw_val

            elif wire_type == 1:        # 64-bit little-endian
                if pos + 8 > len(data):
                    break
                value = int.from_bytes(data[pos:pos + 8], "little")
                pos += 8

            elif wire_type == 2:        # length-delimited
                length, pos = _read_varint(data, pos)
                if pos + length > len(data):
                    break
                raw = data[pos:pos + length]
                pos += length

                if depth < 10 and length > 0:
                    # Accept as a nested message only if parsing consumes *all*
                    # bytes of the payload — partial matches are treated as
                    # plain text to avoid misinterpreting string data.
                    try:
                        nested, consumed = _decode_protobuf_pure_full(raw, depth + 1)
                        if nested and consumed == length:
                            value = nested
                        else:
                            value = raw.decode("utf-8", errors="replace")
                    except Exception:
                        value = raw.decode("utf-8", errors="replace")
                else:
                    value = raw.decode("utf-8", errors="replace")

            elif wire_type == 5:        # 32-bit little-endian
                if pos + 4 > len(data):
                    break
                value = int.from_bytes(data[pos:pos + 4], "little")
                pos += 4

            else:
                # Unknown wire type — cannot continue parsing safely
                break

        except (ValueError, IndexError):
            break

        fid = str(field_number)
        if fid in result:
            if not isinstance(result[fid], list):
                result[fid] = [result[fid]]
            result[fid].append(value)
        else:
            result[fid] = value

    return result


def _decode_protobuf_pure_full(data: bytes, depth: int) -> tuple[dict, int]:
    """
    Internal helper: like _decode_protobuf_pure but also returns the number of
    bytes consumed, so callers can verify the parse covered the whole payload.
    """
    result: dict = {}
    pos = 0

    while pos < len(data):
        try:
            tag, pos = _read_varint(data, pos)
        except ValueError:
            break

        field_number = tag >> 3
        wire_type = tag & 0x07

        if field_number == 0:
            break

        try:
            if wire_type == 0:
                raw_val, pos = _read_varint(data, pos)
                value: Any = raw_val

            elif wire_type == 1:
                if pos + 8 > len(data):
                    break
                value = int.from_bytes(data[pos:pos + 8], "little")
                pos += 8

            elif wire_type == 2:
                length, pos = _read_varint(data, pos)
                if pos + length > len(data):
                    break
                raw = data[pos:pos + length]
                pos += length

                if depth < 10 and length > 0:
                    try:
                        nested, consumed = _decode_protobuf_pure_full(raw, depth + 1)
                        if nested and consumed == length:
                            value = nested
                        else:
                            value = raw.decode("utf-8", errors="replace")
                    except Exception:
                        value = raw.decode("utf-8", errors="replace")
                else:
                    value = raw.decode("utf-8", errors="replace")

            elif wire_type == 5:
                if pos + 4 > len(data):
                    break
                value = int.from_bytes(data[pos:pos + 4], "little")
                pos += 4

            else:
                break

        except (ValueError, IndexError):
            break

        fid = str(field_number)
        if fid in result:
            if not isinstance(result[fid], list):
                result[fid] = [result[fid]]
            result[fid].append(value)
        else:
            result[fid] = value

    return result, pos


def _parse_proto_raw(text: str) -> dict:
    """Parse ``protoc --decode_raw`` text output into {str(field_id): value}."""
    result: dict = {}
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


def _decode_protobuf(data: bytes) -> tuple[dict | None, str | None]:
    """
    Decode a raw protobuf message without requiring any external tools.

    The pure-Python decoder is always tried first.  If ``protoc`` is available
    on ``PATH`` its output is preferred (it handles edge-cases more robustly),
    but the tool works fully autonomously without it.

    Input is truncated to _PROTOC_MAX_BYTES to prevent DoS on oversized blobs.
    Returns (parsed_dict, None) on success or (None, error_message).
    """
    if len(data) > _PROTOC_MAX_BYTES:
        data = data[:_PROTOC_MAX_BYTES]

    # ── Pure-Python decoder (always available, no external dependencies) ──────
    try:
        result = _decode_protobuf_pure(data)
        if result:
            return result, None
    except Exception as exc:
        pure_err = str(exc)
    else:
        pure_err = "empty decode"

    # ── Optional: try protoc for a potentially higher-quality result ──────────
    try:
        r = subprocess.run(
            ["protoc", "--decode_raw"],
            input=data, capture_output=True, timeout=5,
        )
        if r.returncode == 0:
            parsed = _parse_proto_raw(r.stdout.decode(errors="replace"))
            if parsed:
                return parsed, None
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        pass

    return None, pure_err


# ─────────────────────────────────────────────────────────────────────────────
# FLATTEN HELPER  (from oracle_schema.py)
# ─────────────────────────────────────────────────────────────────────────────

def _flatten(obj: Any, prefix: str = "") -> dict:
    """Recursively flatten nested dict/list into dotted-key → leaf-value pairs."""
    result: dict = {}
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


# ─────────────────────────────────────────────────────────────────────────────
# TOP-LEVEL UNIFIED DECODER  (from schema_infer.py + oracle_schema.py)
# ─────────────────────────────────────────────────────────────────────────────

def _try_decompress(data: bytes) -> tuple[bytes, str | None]:
    """
    Attempt one layer of decompression.
    Returns (payload, wrapper_name) or (data, None) if not compressed.
    Supports gzip, bz2, zlib (3 headers), and zstd.
    """
    if data[:2] == b'\x1f\x8b':
        try:
            return gzip.decompress(data), "gzip"
        except Exception:
            pass
    if data[:3] == b'BZh':
        try:
            return bz2.decompress(data), "bz2"
        except Exception:
            pass
    for magic in (b'\x78\x9c', b'\x78\xda', b'\x78\x01'):
        if data[:2] == magic:
            try:
                return zlib.decompress(data), "zlib"
            except Exception:
                pass
    if data[:4] == b'\x28\xb5\x2f\xfd':
        if _HAS_ZSTD:
            try:
                return _zstd.decompress(data), "zstd"
            except Exception:
                pass
    return data, None


def decode_top_level(data: bytes) -> tuple[Any, str, float, str | None]:
    """
    Best-effort whole-blob decode with format detection and confidence scoring.

    Probe order: decompress → bplist → xml_plist → JSON → protobuf.

    Returns (decoded_obj, format_name, confidence_0_to_1, compression_wrapper).
    decoded_obj is None when all format attempts fail.
    """
    decompressed, wrapper = _try_decompress(data)
    d = decompressed

    # binary plist
    if d[:6] == b'bplist':
        try:
            return plistlib.loads(d), "bplist", 1.0, wrapper
        except Exception:
            pass

    # XML plist (both <?xml and <plist openings)
    if d[:5] == b'<?xml' or d[:6] == b'<plist':
        try:
            return plistlib.loads(d), "xml_plist", 1.0, wrapper
        except Exception:
            pass

    # JSON
    if d[:1] in (b'{', b'['):
        try:
            return json.loads(d), "json", 0.95, wrapper
        except Exception:
            pass

    # Protobuf — score first, then try protoc
    proto_score = _protobuf_score(d)
    if proto_score > 0.6:
        obj, err = _decode_protobuf(d)
        if obj is not None:
            return obj, "protobuf", proto_score, wrapper
        # Report the detection even when protoc is absent
        return None, "protobuf", proto_score, wrapper

    return None, "unknown", 0.0, wrapper


def decode_quality_score(decoded: Any, fmt: str) -> float:
    """
    Score 0–1 for how confident we are a decode is meaningful.
    Combines printable-character ratio, Apple-telemetry fingerprints,
    valid timestamps, structural depth, and bundle-ID presence.
    """
    if decoded is None:
        return 0.0
    text = json.dumps(decoded, default=str)
    score = 0.0
    printable = sum(1 for c in text if 32 <= ord(c) < 127)
    score += 0.3 * (printable / max(len(text), 1))
    for anchor in KNOWN_ANCHORS:
        if anchor in text:
            score += 0.15
            break
    if re.search(r'\b1[5-9]\d{8}\b', text):
        score += 0.15
    if isinstance(decoded, dict) and len(decoded) > 2:
        score += 0.2
    if re.search(r'com\.apple\.\w+', text):
        score += 0.2
    return min(score, 1.0)


# ─────────────────────────────────────────────────────────────────────────────
# FIELD SEMANTIC ANNOTATION  (from schema_infer.py)
# ─────────────────────────────────────────────────────────────────────────────

def annotate_fields(decoded: Any) -> dict[str, Any]:
    """
    Walk a decoded object and return a map of field_path → annotation dict
    containing the leaf value plus any inferred type or anchor label.
    Only fields where at least one inference was made are included.
    """
    annotations: dict[str, Any] = {}
    for key, val in _flatten(decoded).items():
        v = str(val)
        entry: dict[str, Any] = {"value": val}
        typ    = _infer_type(v)
        anchor = _anchor_label(v)
        if typ:
            entry["type"] = typ
        if anchor:
            entry["anchor"] = anchor
        if len(entry) > 1:
            annotations[key] = entry
    return annotations


# ─────────────────────────────────────────────────────────────────────────────
# SCHEMA INFERENCE ENGINE  (from schema_infer.py)
# ─────────────────────────────────────────────────────────────────────────────

class SchemaInferenceEngine:
    """
    Accumulates decoded blobs across files and builds a probabilistic
    field-path → semantic-label mapping by counting anchor hits and type
    pattern matches across all observations.
    """

    def __init__(self) -> None:
        self.field_values: dict[str, list[str]]        = defaultdict(list)
        self.anchor_hits:  dict[str, Counter]          = defaultdict(Counter)
        self.type_hits:    dict[str, Counter]          = defaultdict(Counter)
        self.blob_count:   int                         = 0

    def ingest(self, decoded: Any) -> None:
        """Feed one decoded blob into the engine."""
        flat = _flatten(decoded)
        self.blob_count += 1
        for fid, val in flat.items():
            v = str(val)
            self.field_values[fid].append(v)
            typ    = _infer_type(v)
            anchor = _anchor_label(v)
            if typ:
                self.type_hits[fid][typ] += 1
            if anchor:
                self.anchor_hits[fid][anchor] += 1

    def report(self) -> dict:
        """Return a ranked inference table keyed by field path."""
        results: dict = {}
        for fid, vals in self.field_values.items():
            n      = len(vals)
            anchor = None
            if self.anchor_hits[fid]:
                top    = self.anchor_hits[fid].most_common(1)[0]
                anchor = (top[0], top[1] / n)
            types = self.type_hits[fid].most_common(3)
            results[fid] = {
                "n_observations": n,
                "n_unique":       len(set(vals)),
                "sample_values":  list(set(vals))[:5],
                "anchor_label":   anchor,
                "inferred_types": [(t, c / n) for t, c in types],
                "always_present": n == self.blob_count,
            }
        return results


# ─────────────────────────────────────────────────────────────────────────────
# SQLITE BLOB EXTRACTION  (from oracle_schema.py)
# ─────────────────────────────────────────────────────────────────────────────

def _q(identifier: str) -> str:
    """Return a safely double-quoted SQLite identifier, escaping any embedded quotes."""
    return '"' + identifier.replace('"', '""') + '"'


def get_blob_tables(db_path: Path) -> dict[str, list[str]]:
    """
    Return {table_name: [blob_column_names]} for every table in db_path
    that contains BLOB or untyped columns.

    Falls back to well-known column names (payload, data, content, …) when
    no columns are declared with a blob-like type affinity.
    """
    conn = sqlite3.connect(str(db_path))
    cur  = conn.cursor()
    cur.execute("SELECT name FROM sqlite_master WHERE type='table'")
    tables = [r[0] for r in cur.fetchall()]
    result: dict[str, list[str]] = {}
    for table in tables:
        cur.execute(f"PRAGMA table_info({_q(table)})")
        cols      = cur.fetchall()
        blob_cols = [
            c[1] for c in cols
            if c[2].upper() in ("BLOB", "", "BINARY")
            or any(tok in c[2].upper() for tok in ("BLOB", "BINARY", "DATA"))
        ]
        if not blob_cols:
            known     = {"payload", "data", "content", "blob", "value", "rawData"}
            all_names = {c[1] for c in cols}
            blob_cols = [n for n in known if n in all_names]
        if blob_cols:
            result[table] = blob_cols
    conn.close()
    return result


def extract_sqlite_blobs(
    path: Path,
    outdir: Path,
    stem: str,
    engine: SchemaInferenceEngine | None,
) -> list[Finding]:
    """
    Open a SQLite database, find every blob column via get_blob_tables(),
    decode each blob with decode_top_level(), write decoded JSON and
    semantic annotations, and return a Finding per blob.
    """
    findings: list[Finding] = []
    try:
        blob_tables = get_blob_tables(path)
    except Exception as e:
        print(f"  [sqlite] could not open {path}: {e}", file=sys.stderr)
        return findings

    if not blob_tables:
        print(f"  [sqlite] no blob columns found in {path}")
        return findings

    conn     = sqlite3.connect(str(path))
    cur      = conn.cursor()
    blob_idx = 0

    for table, blob_cols in blob_tables.items():
        all_cols = [
            c[1] for c in cur.execute(f"PRAGMA table_info({_q(table)})").fetchall()
        ]
        for row in cur.execute(f"SELECT * FROM {_q(table)}").fetchall():
            row_dict = dict(zip(all_cols, row))
            for col in blob_cols:
                raw = row_dict.get(col)
                if not raw or not isinstance(raw, bytes) or len(raw) == 0:
                    continue

                decoded, fmt, conf, wrapper = decode_top_level(raw)
                quality  = decode_quality_score(decoded, fmt)
                out_stem = f"{stem}.{safe_name(table)}.{safe_name(col)}.{blob_idx:04d}"
                note_parts = [f"fmt={fmt}", f"conf={conf:.2f}", f"quality={quality:.2f}"]
                if wrapper:
                    note_parts.append(f"wrapper={wrapper}")

                if decoded is not None:
                    out_path = outdir / f"{out_stem}.decoded.json"
                    write_text(out_path, json.dumps(decoded, indent=2, default=str))
                    ann = annotate_fields(decoded)
                    if ann:
                        ann_path = outdir / f"{out_stem}.annotations.json"
                        write_text(ann_path, json.dumps(ann, indent=2, default=str))
                        note_parts.append(f"annotations={len(ann)}")
                    if engine is not None:
                        engine.ingest(decoded)
                    findings.append(
                        Finding("sqlite_blob_decoded", blob_idx, str(out_path),
                                "  ".join(note_parts))
                    )
                else:
                    raw_path = outdir / f"{out_stem}.raw.bin"
                    write_bytes(raw_path, raw)
                    findings.append(
                        Finding("sqlite_blob_raw", blob_idx, str(raw_path),
                                "  ".join(note_parts))
                    )

                blob_idx += 1

    conn.close()
    return findings


def extract_strings(data: bytes, min_len: int = 5) -> list[str]:
    out: list[str] = []
    buf = bytearray()

    for b in data:
        if b in PRINTABLE:
            buf.append(b)
        else:
            if len(buf) >= min_len:
                out.append(buf.decode("utf-8", errors="replace"))
            buf.clear()

    if len(buf) >= min_len:
        out.append(buf.decode("utf-8", errors="replace"))

    return out


def byte_offset_from_char(text: str, char_pos: int) -> int:
    return len(text[:char_pos].encode("utf-8", errors="ignore"))


def try_parse_json_from_text(text: str, start_char: int) -> tuple[Any, int] | None:
    try:
        obj, end = json.JSONDecoder().raw_decode(text[start_char:])
        return obj, start_char + end
    except Exception:
        return None


def maybe_write_notebook_exports(obj: Any, outdir: Path, stem: str, index: int) -> None:
    if not isinstance(obj, dict):
        return

    sources = obj.get("sources")
    if not isinstance(sources, list):
        return

    md_path = outdir / f"{stem}.json.{index:03d}.sources.md"
    csv_path = outdir / f"{stem}.json.{index:03d}.sources_index.csv"

    with md_path.open("w", encoding="utf-8") as f:
        for i, src in enumerate(sources):
            if not isinstance(src, dict):
                continue
            title = src.get("title") or src.get("name") or f"source_{i}"
            body = src.get("full_text") or src.get("text") or src.get("content") or ""
            insights = src.get("insights")

            f.write(f"\n\n# [{i}] {title}\n\n")

            if insights:
                f.write("## Insights\n\n")
                if isinstance(insights, list):
                    for item in insights:
                        f.write(f"- {item}\n")
                else:
                    f.write(str(insights) + "\n")
                f.write("\n")

            f.write(str(body))

    with csv_path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["index", "id", "title", "text_chars", "keys"])

        for i, src in enumerate(sources):
            if not isinstance(src, dict):
                writer.writerow([i, "", "", 0, ""])
                continue

            body = src.get("full_text") or src.get("text") or src.get("content") or ""
            writer.writerow([
                i,
                src.get("id", ""),
                src.get("title") or src.get("name") or "",
                len(str(body)),
                ",".join(src.keys()),
            ])


def extract_json_payloads(data: bytes, outdir: Path, stem: str, max_candidates: int = 20000) -> list[Finding]:
    findings: list[Finding] = []
    text = data.decode("utf-8", errors="ignore")
    candidate_positions = [m.start() for m in re.finditer(r"[\{\[]", text)]

    count = 0
    seen_ranges: list[tuple[int, int]] = []

    for pos in candidate_positions[:max_candidates]:
        if any(a <= pos < b for a, b in seen_ranges):
            continue

        parsed = try_parse_json_from_text(text, pos)
        if parsed is None:
            continue

        obj, end = parsed
        if end <= pos:
            continue

        raw_len = end - pos
        if raw_len < 20:
            continue

        offset = byte_offset_from_char(text, pos)
        json_path = outdir / f"{stem}.json.{count:03d}.json"
        write_text(json_path, json.dumps(obj, indent=2, ensure_ascii=False, default=str))

        note = ""
        if isinstance(obj, dict):
            keys = list(obj.keys())[:10]
            note = "keys=" + ",".join(map(str, keys))
            maybe_write_notebook_exports(obj, outdir, stem, count)
        elif isinstance(obj, list):
            note = f"list_len={len(obj)}"

        findings.append(Finding("json", offset, str(json_path), note))
        seen_ranges.append((pos, end))
        count += 1

    return findings


def extract_plists(data: bytes, outdir: Path, stem: str) -> list[Finding]:
    findings: list[Finding] = []
    count = 0

    start = 0
    while True:
        off = data.find(b"bplist00", start)
        if off == -1:
            break

        try:
            obj = plistlib.loads(data[off:])
            path = outdir / f"{stem}.plist.{count:03d}.json"
            write_text(path, json.dumps(obj, indent=2, ensure_ascii=False, default=str))
            findings.append(Finding("binary_plist", off, str(path)))
            count += 1
        except Exception:
            pass

        start = off + 1

    start = 0
    while True:
        off = data.find(b"<?xml", start)
        if off == -1:
            break

        end = data.find(b"</plist>", off)
        if end != -1:
            end += len(b"</plist>")
            try:
                obj = plistlib.loads(data[off:end])
                path = outdir / f"{stem}.plist.{count:03d}.json"
                write_text(path, json.dumps(obj, indent=2, ensure_ascii=False, default=str))
                findings.append(Finding("xml_plist", off, str(path)))
                count += 1
            except Exception:
                pass

        start = off + 1

    return findings


def extract_compressed(data: bytes, outdir: Path, stem: str) -> list[Finding]:
    findings: list[Finding] = []

    signatures = [
        ("gzip", b"\x1f\x8b", lambda b: gzip.decompress(b)),
        ("bz2", b"BZh", lambda b: bz2.decompress(b)),
        ("zlib", b"\x78\x9c", lambda b: zlib.decompress(b)),
        ("zlib", b"\x78\xda", lambda b: zlib.decompress(b)),
        ("zlib", b"\x78\x01", lambda b: zlib.decompress(b)),
    ]

    for kind, sig, func in signatures:
        start = 0
        count = 0

        while True:
            off = data.find(sig, start)
            if off == -1:
                break

            try:
                payload = func(data[off:])
                if len(payload) >= 16:
                    path = outdir / f"{stem}.{kind}.{count:03d}.bin"
                    write_bytes(path, payload)
                    findings.append(Finding(kind, off, str(path), f"decompressed_bytes={len(payload)}"))
                    count += 1
            except Exception:
                pass

            start = off + 1

    return findings


def find_sqlite_offsets(data: bytes, outdir: Path, stem: str) -> list[Finding]:
    findings: list[Finding] = []
    magic = b"SQLite format 3\x00"
    start = 0

    while True:
        off = data.find(magic, start)
        if off == -1:
            break

        path = outdir / f"{stem}.sqlite_offset_{off}.sqlite"
        write_bytes(path, data[off:])

        note = "possible SQLite database carved from this offset"
        try:
            con = sqlite3.connect(str(path))
            rows = con.execute("select name, type from sqlite_master order by type, name").fetchall()
            con.close()
            note = "tables=" + ",".join(name for name, typ in rows[:20])
        except Exception as e:
            note = f"SQLite header found, but carved db did not validate fully: {e}"

        findings.append(Finding("sqlite", off, str(path), note))
        start = off + len(magic)

    return findings


def inspect_one(
    path: Path,
    root_outdir: Path,
    min_string: int,
    engine: SchemaInferenceEngine | None = None,
) -> dict[str, Any]:
    data   = path.read_bytes()
    stem   = safe_name(path.name)
    outdir = root_outdir / stem
    outdir.mkdir(parents=True, exist_ok=True)

    findings: list[Finding] = []

    # ── SQLite database: extract and decode every blob column directly ─────
    is_sqlite = data[:len(SQLITE_MAGIC)] == SQLITE_MAGIC
    if is_sqlite:
        print(f"\n==> {path}  [SQLite database]")
        findings.extend(extract_sqlite_blobs(path, outdir, stem, engine))
    else:
        # ── Whole-blob top-level decode (before sub-pattern scanning) ──────
        decoded, fmt, conf, wrapper = decode_top_level(data)
        quality = decode_quality_score(decoded, fmt)

        if decoded is not None:
            tl_path = outdir / f"{stem}.toplevel.{fmt}.json"
            write_text(tl_path, json.dumps(decoded, indent=2, default=str))
            note = f"fmt={fmt}  conf={conf:.2f}  quality={quality:.2f}"
            if wrapper:
                note += f"  wrapper={wrapper}"
            findings.append(Finding(f"decoded_{fmt}", 0, str(tl_path), note))

            # Write semantic field annotations alongside the decoded output
            ann = annotate_fields(decoded)
            if ann:
                ann_path = outdir / f"{stem}.toplevel.annotations.json"
                write_text(ann_path, json.dumps(ann, indent=2, default=str))
                findings.append(
                    Finding("semantic_annotations", 0, str(ann_path),
                            f"annotated_fields={len(ann)}")
                )

            if engine is not None:
                engine.ingest(decoded)
        elif fmt != "unknown":
            # Format detected but decode failed (e.g. protoc absent) — report it
            findings.append(
                Finding(f"detected_{fmt}", 0, str(path),
                        f"conf={conf:.2f}  quality=0  decode_failed")
            )

        # ── Sub-pattern scanning (existing approach, always runs) ──────────
        findings.extend(extract_json_payloads(data, outdir, stem))
        findings.extend(extract_plists(data, outdir, stem))
        findings.extend(extract_compressed(data, outdir, stem))
        findings.extend(find_sqlite_offsets(data, outdir, stem))

    strings      = extract_strings(data, min_len=min_string)
    strings_path = outdir / f"{stem}.strings.txt"
    write_text(strings_path, "\n".join(strings))
    findings.append(Finding("strings", 0, str(strings_path), f"strings={len(strings)}"))

    summary = {
        "input":      str(path),
        "size_bytes": len(data),
        "outdir":     str(outdir),
        "findings":   [asdict(f) for f in findings],
    }

    summary_path = outdir / f"{stem}.summary.json"
    write_text(summary_path, json.dumps(summary, indent=2, ensure_ascii=False))

    if not is_sqlite:
        print(f"\n==> {path}")
    print(f"size: {len(data):,} bytes")
    print(f"out:  {outdir}")

    for f in findings:
        print(f"- {f.kind} at offset {f.offset}: {f.path}" + (f"  ({f.note})" if f.note else ""))

    return summary


def expand_inputs(paths: list[Path], recursive: bool) -> list[Path]:
    out: list[Path] = []

    for p in paths:
        if p.is_dir():
            pattern = "**/*" if recursive else "*"
            for child in p.glob(pattern):
                if child.is_file():
                    out.append(child)
        elif p.exists() and p.is_file():
            out.append(p)
        else:
            print(f"warning: not found or not a file: {p}", file=sys.stderr)

    seen: set[Path] = set()
    deduped: list[Path] = []
    for p in out:
        rp = p.resolve()
        if rp not in seen:
            deduped.append(p)
            seen.add(rp)

    return deduped


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="blobread",
        description=(
            "Best-effort extractor for opaque binary blob and SQLite database files. "
            "Decodes JSON, Apple plists (binary and XML), protobuf (via protoc), "
            "compressed streams (gzip/bz2/zlib/zstd), embedded SQLite databases, "
            "and emits semantic field annotations with optional cross-blob schema inference."
        ),
    )
    parser.add_argument(
        "inputs", nargs="+", type=Path,
        help="Blob files, SQLite .db files, log files, or directories",
    )
    parser.add_argument(
        "-o", "--out", type=Path, default=Path("blobread_out"),
        help="Output directory (default: blobread_out)",
    )
    parser.add_argument(
        "--min-string", type=int, default=5,
        help="Minimum printable string length (default: 5)",
    )
    parser.add_argument(
        "-r", "--recursive", action="store_true",
        help="When an input is a directory, scan recursively",
    )
    parser.add_argument(
        "--schema-infer", action="store_true",
        help=(
            "Accumulate all decoded blobs and emit inferred_schema.json — "
            "a probabilistic field-path → semantic-label mapping built from "
            "anchor hits, type patterns (UUID, timestamp, bundle ID …), "
            "and Apple telemetry ground-truth seeds."
        ),
    )
    args = parser.parse_args(argv)

    files = expand_inputs(args.inputs, args.recursive)
    if not files:
        print("error: no readable input files", file=sys.stderr)
        return 2

    args.out.mkdir(parents=True, exist_ok=True)

    engine: SchemaInferenceEngine | None = (
        SchemaInferenceEngine() if args.schema_infer else None
    )

    all_summaries = []
    for p in files:
        try:
            all_summaries.append(inspect_one(p, args.out, args.min_string, engine))
        except Exception as e:
            print(f"\n==> {p}")
            print(f"error: {e}", file=sys.stderr)

    # ── Emit cross-blob schema inference report ────────────────────────────
    if engine is not None and engine.blob_count > 0:
        report   = engine.report()
        rep_path = args.out / "inferred_schema.json"
        write_text(rep_path, json.dumps(report, indent=2, default=str))

        print(f"\n=== INFERRED SCHEMA ({engine.blob_count} blobs) ===")
        for fid, info in sorted(report.items()):
            label = "???"
            if info["anchor_label"]:
                a, c  = info["anchor_label"]
                label = f"{a} (conf={c:.0%})"
            elif info["inferred_types"]:
                label = ", ".join(f"{t}({c:.0%})" for t, c in info["inferred_types"])
            print(f"  {str(fid):>40}: {label}")
        print(f"  → {rep_path}")

    index_path = args.out / "blobread_index.json"
    write_text(index_path, json.dumps(all_summaries, indent=2, ensure_ascii=False))

    print(f"\nWrote combined index: {index_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
