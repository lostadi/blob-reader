# blobread

Best-effort extractor for opaque binary blob files.

Usage:

    blobread file.blob -o out

It attempts to extract embedded JSON, Apple plists, compressed payloads, SQLite databases, and readable strings.
