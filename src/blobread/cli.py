from __future__ import annotations

import argparse
import bz2
import csv
import gzip
import json
import plistlib
import re
import sqlite3
import sys
import zlib
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any


PRINTABLE = set(range(32, 127)) | {9, 10, 13}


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


def inspect_one(path: Path, root_outdir: Path, min_string: int) -> dict[str, Any]:
    data = path.read_bytes()
    stem = safe_name(path.name)
    outdir = root_outdir / stem
    outdir.mkdir(parents=True, exist_ok=True)

    findings: list[Finding] = []
    findings.extend(extract_json_payloads(data, outdir, stem))
    findings.extend(extract_plists(data, outdir, stem))
    findings.extend(extract_compressed(data, outdir, stem))
    findings.extend(find_sqlite_offsets(data, outdir, stem))

    strings = extract_strings(data, min_len=min_string)
    strings_path = outdir / f"{stem}.strings.txt"
    write_text(strings_path, "\n".join(strings))
    findings.append(Finding("strings", 0, str(strings_path), f"strings={len(strings)}"))

    summary = {
        "input": str(path),
        "size_bytes": len(data),
        "outdir": str(outdir),
        "findings": [asdict(f) for f in findings],
    }

    summary_path = outdir / f"{stem}.summary.json"
    write_text(summary_path, json.dumps(summary, indent=2, ensure_ascii=False))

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
        description="Best-effort extractor for opaque blob/database files."
    )
    parser.add_argument("inputs", nargs="+", type=Path, help="Blob files, SST files, logs, or directories")
    parser.add_argument("-o", "--out", type=Path, default=Path("blobread_out"), help="Output directory")
    parser.add_argument("--min-string", type=int, default=5, help="Minimum printable string length")
    parser.add_argument("-r", "--recursive", action="store_true", help="When an input is a directory, scan recursively")
    args = parser.parse_args(argv)

    files = expand_inputs(args.inputs, args.recursive)
    if not files:
        print("error: no readable input files", file=sys.stderr)
        return 2

    args.out.mkdir(parents=True, exist_ok=True)

    all_summaries = []
    for p in files:
        try:
            all_summaries.append(inspect_one(p, args.out, args.min_string))
        except Exception as e:
            print(f"\n==> {p}")
            print(f"error: {e}", file=sys.stderr)

    index_path = args.out / "blobread_index.json"
    write_text(index_path, json.dumps(all_summaries, indent=2, ensure_ascii=False))

    print(f"\nWrote combined index: {index_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
