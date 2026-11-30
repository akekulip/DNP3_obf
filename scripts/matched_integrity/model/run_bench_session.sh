#!/usr/bin/env bash
# Use one verified compiler package for every relay/mode in the private SDK model.
set -euo pipefail
if [[ $# -lt 4 || ! "$2" =~ ^sel(751|787)$ || ! "$3" =~ ^(both|off)$ ]]; then
    echo "Usage: $0 PACKAGE sel751|sel787 both|off NEW_MODEL_DIR [driver args]" >&2
    exit 2
fi
here=$(cd -- "$(dirname -- "$0")" && pwd)
root=$(cd -- "$here/../../.." && pwd)
build=$(realpath "$1")
relay=$2
mode=$3
out=$(realpath -m "$4")
shift 4
repo=${MODEL_REPO:-$HOME/Projects/DNP3-primitives}
evidence=$root/results/matched_add_split_20261129/evidence
test ! -e "$out"
python3 "$repo/scripts/profile.py" "$build" --verify
export MODEL_SDE=${MODEL_SDE:-$HOME/bf-sde-9.13.2} WAIT=${WAIT:-35} PYTHONDONTWRITEBYTECODE=1
MIXED_PARENT_NETNS=$(readlink /proc/self/ns/net)
export MIXED_PARENT_NETNS
export PYTHONPATH="$here:$evidence/runner/model:$evidence/runner:$here/../bench:$evidence/runner/frozen_deps:$repo/scripts/hardware/active_harness:$repo/scripts/model:$repo/scripts/checks:$repo/scripts/hardware"
export PORT_MAP="$build/response_only.inputs.json"
exec flock /tmp/nomad-codex-sdk-model.lock "$repo/scripts/model/launch_model.sh" \
    -p "$build/compile_local/out" -o "$out" -P '9 10 48 64 68 180 182 196' \
    -d "$here/bench_session_witness.py" -- --relay "$relay" --mode "$mode" \
    --native-observations "$evidence/hardware/native/$relay/evidence/observations.json" --model-repo "$repo" \
    --install-receipt "$evidence/management/$relay/install.json" "$@"

