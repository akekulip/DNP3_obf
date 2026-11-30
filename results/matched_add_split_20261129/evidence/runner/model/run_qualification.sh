#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 3 ]]; then
    echo "Usage: $0 BUILD_PACKAGE NATIVE_ROOT NEW_QUALIFICATION_DIR" >&2
    exit 2
fi
build=$(realpath "$1")
native=$(realpath "$2")
out=$(realpath -m "$3")
repo=${MODEL_REPO:-$HOME/Projects/DNP3-primitives}
legacy=${INTEGRITY_SDK_HELPERS:-/tmp/integrity_read_hw_20261121.BQHNkzb6}
model=${MATCHED_MODEL_HELPERS:-$build/model}
export MATCHED_BENCH_HELPERS=${MATCHED_BENCH_HELPERS:-$build/bench}
export MATCHED_INGRESS_WITNESS=0 PYTHONDONTWRITEBYTECODE=1
test -s "$model/run_model.sh"
test -s "$model/certificate.py"
test -s "$legacy/verify_integrity.py"
mkdir "$out"

for relay in sel751 sel787; do
    flock /tmp/nomad-codex-sdk-model.lock bash "$model/run_model.sh" \
        "$build" "$relay" "$native" "$out/$relay"
done

export PYTHONPATH="$MATCHED_BENCH_HELPERS:$legacy:$repo/scripts/hardware/active_harness:$repo/scripts/model:$repo/scripts/checks:$repo/scripts/hardware"
python3 "$model/certificate.py" --build "$build" --native "$native" \
    --sel751 "$out/sel751" --sel787 "$out/sel787" --output "$out/sdk_certificate.json"
