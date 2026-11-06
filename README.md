# blobread

![blobread](docs/assets/portfolio-banner.svg)

I built blobread to make opaque files easier to inspect. Give it bytes; it tries several representations and keeps the recovered material alongside an index of what it found.

The implementation handles embedded JSON, Apple plists, compressed streams, SQLite signatures, strings, and heuristic protobuf/schema inspection. These are candidate interpretations. A plausible decode is not a recovered specification.

## Start with a disposable input

Use Python 3.10 or newer for this source snapshot:

```sh
python3 -m pip install -e .
blobread sample.blob -o ./blobread-output
blobread sample.blob -o ./blobread-output --schema-infer
```

`-r` enables recursive directory input. Keep the output outside the input tree. The command can catch an error for an individual file and continue, so inspect the generated index and per-file results instead of treating exit status alone as successful extraction.

## What has been checked

A focused synthetic-input smoke on 6 November 2026 recovered the exact JSON payload from plain JSON and gzip inputs, retained the exact decompressed bytes, and indexed both inputs. This did not test package installation, SQLite recovery, malformed-input robustness, or every decoder.

The main implementation is [src/blobread/cli.py](src/blobread/cli.py). The repository also retains exploratory schema helpers. A public release should separate those tools from generated output and personal publishing scripts.
