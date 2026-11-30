#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 4 || ! "$2" =~ ^sel(751|787)$ ]]; then
    echo "Usage: $0 BUILD_PACKAGE sel751|sel787 NATIVE_ROOT NEW_MODEL_EVIDENCE_DIR" >&2
    exit 2
fi
here=$(cd -- "$(dirname -- "$0")" && pwd)
build=$(realpath "$1")
relay=$2
native=$(realpath "$3/$relay/evidence/observations.json")
out=$(realpath -m "$4")
repo=${MODEL_REPO:-$HOME/Projects/DNP3-primitives}
legacy=${INTEGRITY_SDK_HELPERS:-/tmp/integrity_read_hw_20261121.BQHNkzb6}
model=${MATCHED_MODEL_HELPERS:-$build/model}
bench=${MATCHED_BENCH_HELPERS:-$build/bench}
test -s "$legacy/mixed_sdk_driver.py"
test -s "$model/model_witness.py"
test -s "$bench/qualified.py"
test ! -e "$out"

export MODEL_SDE=${MODEL_SDE:-$HOME/bf-sde-9.13.2} WAIT=${WAIT:-35}
export PYTHONDONTWRITEBYTECODE=1
MIXED_PARENT_NETNS=$(readlink /proc/self/ns/net)
export MIXED_PARENT_NETNS
export PYTHONPATH="$model:$bench:$legacy:$repo/scripts/hardware/active_harness:$repo/scripts/model:$repo/scripts/checks:$repo/scripts/hardware"
export PORT_MAP="$build/response_only.inputs.json"
exec flock /tmp/nomad-codex-sdk-model.lock "$repo/scripts/model/launch_model.sh" \
    -p "$build/compile_local/out" -o "$out" -P '9 48 64 68 180 182 196' \
    -d "$here/timed_witness.py" -- --relay "$relay" --native-observations "$native" --model-repo "$repo"
