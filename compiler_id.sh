#!/usr/bin/env bash
# Compiler detector launcher: report likely compiler/library signatures for a DOS EXE/COM.
# Usage: ./compiler_id.sh PROGRAM.EXE [extra tools.compiler_id args]
set -euo pipefail
root=$(cd -- "$(dirname -- "$0")" && pwd)
# Resolve the package here and keep input and output paths relative to the caller.
export PYTHONPATH="$root${PYTHONPATH:+:$PYTHONPATH}"
exec nice -n 10 env PYTHON_JIT=1 "$root/.venv/bin/python" -P -m tools.compiler_id \
    --catalog "$root/signature_catalogs/all_compilers_catalog_bundle.zip" "$@"
