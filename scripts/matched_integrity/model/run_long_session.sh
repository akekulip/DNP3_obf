#!/usr/bin/env bash
# Package one P4 source with the harness compiler wrapper and run long_session_witness.py in the private Tofino SDK
# model (isolated network namespace; no switch or relay is contacted).
# Usage: run_long_session.sh SOURCE.p4 sel751|sel787 NEW_OUTPUT_DIR [--reads N] [--gen-preset 0xfffb]
# Needs MODEL_REPO (default ~/Projects/DNP3-primitives) for build.py, launch_model.sh and the model helpers, and the
# as-run runner modules committed under results/matched_add_split_20261129/evidence/runner.
set -euo pipefail
if [[ $# -lt 3 || ! "$2" =~ ^sel(751|787)$ ]]; then
    echo "Usage: $0 SOURCE.p4 sel751|sel787 NEW_OUTPUT_DIR [driver args]" >&2
    exit 2
fi
here=$(cd -- "$(dirname -- "$0")" && pwd)
root=$(cd -- "$here/../../.." && pwd)
source=$(realpath "$1")
relay=$2
out=$(realpath -m "$3")
shift 3
repo=${MODEL_REPO:-$HOME/Projects/DNP3-primitives}
evidence=$root/results/matched_add_split_20261129/evidence
test ! -e "$out"
mkdir -p "$out"
# Package exactly as the qualification did: the sealed build's own profile template, the harness packager, a verified
# SDK 9.13.2 compile with event logging, and recorded artifact pins.
python3 "$repo/scripts/profile.py" "$out/pkg" --source "$source" --template "$evidence/build/profile_template.json" \
    --compile --event-logger > "$out/build.log" 2>&1
python3 "$repo/scripts/profile.py" "$out/pkg" --verify >> "$out/build.log"
export MODEL_SDE=${MODEL_SDE:-$HOME/bf-sde-9.13.2} WAIT=${WAIT:-35} PYTHONDONTWRITEBYTECODE=1
MIXED_PARENT_NETNS=$(readlink /proc/self/ns/net)
export MIXED_PARENT_NETNS
export PYTHONPATH="$here:$evidence/runner/model:$evidence/runner:$evidence/runner/frozen_deps:$repo/scripts/hardware/active_harness:$repo/scripts/model:$repo/scripts/checks:$repo/scripts/hardware"
export PORT_MAP="$out/pkg/response_only.inputs.json"
exec flock /tmp/nomad-codex-sdk-model.lock "$repo/scripts/model/launch_model.sh" \
    -p "$out/pkg/compile_local/out" -o "$out/model" -P '9 48 64 68 180 182 196' \
    -d "$here/long_session_witness.py" -- --relay "$relay" \
    --native-observations "$evidence/hardware/native/$relay/evidence/observations.json" --model-repo "$repo" "$@"
