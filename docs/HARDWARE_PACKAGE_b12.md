# b12 hardware-ready package (prepared offline 2026-11-04; nothing here has touched the switch, relay or Vision)

> **In this repo (since 4 Nov).** The package was a prep copy of the repo with three files swapped in. Those three
> files are kept here under their own names; the canonical names still hold c72:
> - `p4/response_only_b12.p4` for `p4/response_only.p4`;
> - `p4/profile_boundary.json` for `p4/profile_template.json`;
> - `lin/lean/action_observations_b12.json` for `scripts/model/action_observations.json`.
>
> Campaign `_01` below was superseded by `_02` (fresh native observation) and deleted before launch. Results are in
> `docs/HW_RESULTS_b12_20261104.md`.

## What it is

- **Candidate:** b12, `p4/response_only.p4` = `lin/lean/lean_b12.p4`, SHA-256 `d9de3e95…02e929`.
  - Build: c72 lineage, debloated (b11), with the boundary READ images from Dr. Lin's padding procedure.
  - READ mixed 91 → 293 octets (frames 202 + 91, G1V2 1024–1185).
  - READ integrity 134 → 294 octets (frames 160 + 134, G30V4 1024–1085).
  - SELECT/OPERATE 49 → 60 octets.
- **Profile:** `p4/profile_template.json` = the lane's `p4/profile_boundary.json`.
  - Constants file: `tests/fixtures/vectors/constants_two_read_relay_boundary.json`.
- **Code:** identical to snapshot `results/lin_runs/validation/src_b12_05` (scripts, tests, lin).
- **Build and model evidence:** `results/builds/b12` and `results/models/b12`, copied unchanged from the passing gate
  gate_b12_05.
  - That gate ran 17/17 from `src_b12_05`. Its record is in `results/lin_runs/validation/gate_b12_05_record`.
  - `scripts/model/action_observations.json` is that gate's derived observation map, bound to `d9de3e95`.
- **Native observation:** `results/hardware/native/c72_native_20261027_01/` is a read-only copy from the main repo.
  It is the observation the c72–c75 campaigns bound (`relay_wire.json` `cc7c579b…`).
- **Campaign:** `results/hardware/campaigns/lin_b12_qual_20261104_01/`.
  - Made by `matrix.py prepare --definition qualification`: 10 blocks.
  - `manifest.json` holds the exact argv of every block; `freeze.json` binds 582 files.
- **What each config binds:**
  - the build's images, 293/294;
  - the padding counts, 162/62;
  - the padding objects: mixed G1V2 1024–1185, integrity G30V4 1024–1085.

  The host-side trial checker requires each padded READ to carry exactly that object, placed first.

## Verified here (commands re-runnable from this directory)

| Check | Result |
|---|---|
| `python3 scripts/profile.py results/builds/b12 --verify` | source, roles, profiles and package closure match |
| `python3 scripts/model/model_summary.py results/builds/b12 --write --enforce` | `model_gate_passed` |
| `python3 scripts/hardware/freeze_gate.py check <campaign>/freeze.json --config <campaign>/configs/<block>.json` | `OK 0 changed, 0 missing` for blocks 01, 06, 09 and 10 |
| Manifest argv of blocks 01, 06 and 09 with `--dry-run` appended (stdin `/dev/null`) | exit 0 for all three; no `BLOCKED/UNBOUND`; each runs the freeze check |
| `~/.local/state/dnp3-evaluation/tofino1-testbed/ownership.json` SHA-256 before and after | unchanged, `68035227…` |
| Fast unit set (9 files) | 112 passed, 1 skipped (b11 BFRT schema test; no b11 build here) |

The dry-run plans contain the following:
- The switch copy lists `profile_rows.py` and `device_profile.json`.
- Every padded loss rule carries `--relay-padding 1 --read-image 293`.

## Not verifiable offline

1. **Relay traffic and timing on silicon.** The SEL-751 must answer, and the live master must accept the 293/294
   images.
   - The master's codec rule and the host checker's pinned padding object were checked offline against the oracle
     images (see the lane's `docs/FIX_LOG.md`).
2. **ParserValueSet readback** of E's provenance ports on SDE 9.13.2 (open since b9).
3. **The bring-up and restore sequence on the switch**, including the cold swap from the currently loaded build.
4. **Whether the master application accepts the padding points.**
   - The points are G1V2 and G30V4 at indices 1024 and above, with value and flags 0x00 (c72 used 0x00; c76 moved
     G1V2 to ONLINE 0x01).
   - G30V4 has no flags field.

## Running it (not done; needs Philip's go-ahead and the standing hardware procedure)

Run each block with its manifest argv, without `--dry-run`, under the existing guarded-ownership procedure.
Guarded points stay {1, 3}.

The model results under `results/models/b12` are 3.9 GB. This directory sits inside the syncthing-synced home
(`.stignore` excludes only `.cache`).
