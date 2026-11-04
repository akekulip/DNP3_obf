# Independent planner review

Reviewed frozen sources and all five generated fixture files, read-only. No planner, test, fixture, P4, hardware or presentation changes were made by this review.

## Finding

**P2 — Malformed reservation/qualifier options escape the promised status result.**

At `padding_planner.py:431–437`, `list(reserved_range)` and `list(qualifiers)` execute before the `try`. A JSON-null-like `None` value therefore raises `TypeError` instead of returning `status='unsupported'`. The check at line 440 also compares reservation endpoints numerically without requiring integer endpoints. `(1024.0,4095.0)` passes that check and subsequently raises an uncaught `AttributeError` from `float.to_bytes` in `_object_header` (line 254).

Minimal reproduction from the isolated workspace:

```python
import sys
sys.path.insert(0, 'lin')
import padding_planner as p
native = bytes.fromhex('0564104401000000b595c0c081000001020000000165b5')
for options in ({'reserved_range': None}, {'qualifiers': None},
                {'reserved_range': (1024.0, 4095.0)}):
    try:
        print(p.plan_padding(native, 37, **options)['status'])
    except Exception as error:
        print(type(error).__name__, str(error))
```

Observed output:

```text
TypeError 'NoneType' object is not iterable
TypeError 'NoneType' object is not iterable
AttributeError 'float' object has no attribute 'to_bytes'
```

Expected: all three return an explicit `unsupported` result without entering the search. This affects the callable planner API; the current CLI does not expose these reservation/qualifier arguments, and the frozen valid fixture invocations are unaffected. Move option normalization inside the guarded validation and require integral reservation endpoints before arithmetic or encoding. Add regression cases for these exact inputs rather than catching every possible internal exception.

No other reproducible correctness failure was found in the reviewed valid-input bounds. This statement is limited to the checks below; it is not a receiver, P4 or TCP qualification result.

## Verified behavior

- Fresh `python lin/test_padding_planner.py`: **19 tests pass**.
- Fresh `python lin/split_fixture.py --verify`: **five files match**, with no mismatches.
- A separate small enumeration checked 98 exact targets across reserved ranges starting at 128 and 256. It enumerated zero/one extension per type, optional one-/two-octet qualifiers, up to two appended headers and three synthetic points across G1V2, G20V1 and G30V4. It independently serialized extension-plus-append candidates and ranked new-type count, additional-header count, synthetic-point count and application encoding. No mismatch with the planner was observed. This is a finite cross-check, not a proof over the maximum bounds.

The catalogue's static point widths agree with the existing independent checker's declarations. Object headers are five bytes with qualifier 0 and seven bytes with qualifier 1. The planner charges qualifier-promotion growth, synthetic data and the canonical transport/link/CRC overhead before accepting an exact target. The canonical encoded-size function is strictly increasing in application size, so a reachable exact target fixes its canonical frame count; omitting frame count from the inner search score does not change the “fewer additional frames” ordering within that fixed framing policy.

Existing-type priority is implemented as two searches: existing permitted group/variation types are exhausted first, and the complete permitted catalogue is considered only if that tier has no exact solution. Within a tier, the per-type DP and combined Pareto frontier retain bounds on headers and points rather than discarding an infeasible low-type-count state and its feasible alternative. The existing independent exhaustive test covers appended constructions; the additional review enumeration exercised extension/append interactions and qualifier widths.

The optimization claim is correctly bounded by the manifest: canonical 249-application-octet segmentation, ascending contiguous reserved allocation per group/variation, at most one contiguous extension per type, and appended objects at the fragment end. The result does not establish global optimality over other legal fragmentation, insertion positions or point policies. For a fixed canonical framing, lexicographic application ordering also orders the wire images: the first differing application octet occurs before its following CRC, and preceding framing/CRCs are equal.

Legacy READ targets retain the existing `read_policy_expect.construct` output instead of selecting a solver substitute. Fresh tests compare both 00 and 01 policies with their current constants; the 00 images also match retained expected vectors. SBO 49→60 is deliberately not synthesized by this READ planner and remains a separate implementation/byte-image gate.

## Split construction accounting and preservation

The frozen construction has the following exact aggregate accounting:

| Component | Native | Prepared |
|---|---:|---:|
| Application | 313 | 332 |
| Transport headers | 2 | 3 |
| Link headers including header CRCs | 20 | 30 |
| Data-block CRCs | 42 | 44 |
| TCP payload | 377 | 409 |

The 24-byte prefix has 12 user octets: one transport octet, the original four-byte application header and one seven-byte G1V2 object header. Its four declared point octets continue at the beginning of the following 292-byte frame, replacing the old application's header positions there. The original object octets in that frame follow unchanged. The tail appends another seven-byte G1V2 header and one point, increasing 85 to 93 bytes without adding a new CRC block in that frame. Thus the existing TCP children grow by 24 and 8 bytes, respectively.

The original counter's data interval is [245,285) in application coordinates, crossing the native child boundary at 249. The exact application-byte mappings keep those octets in their original TCP children. Transport sequence advancement, FIR/FIN flags, the single application header and 63→0 wrap are exercised in the split tests. The 377→401 predecessor is explicitly diagnostic and cannot satisfy the new both-piece gate.

The manifests make appropriately narrow claims: raw DNP3 lengths/CRCs, retained object bytes and relative payload mappings. They explicitly do not implement TCP ACK translation, timing, receiver behavior or P4 qualification. No such behavior was inferred from these fixtures.

## Policy questions and useful missing coverage

These are boundaries to resolve or document, not proven protocol failures:

1. **Index allocation across variations of one group.** The declared allocator is per `(group,variation)`. For a response containing G20V1 index 0 and G20V2 index 1, a 22-application-byte increase with `permitted_types=((20,1),(20,2))` and `max_points=2` yields two synthetic objects, both at index 1024, one in each variation. The current independent checker permits this because uniqueness is keyed by group, variation and index. The fixture policy and unchanged receiver need to establish whether such dual encodings of the same counter index are permitted for the intended catalogue. This review does not declare the bytes invalid without that evidence. The pinned split uses G1V2 only and is unaffected.
2. **Generalized versus pinned two-child behavior.** `construct_split` preserves both native children. General `plan_padding` accepts up to two complete-frame input pieces but canonicalizes the output to one TCP payload, and can consequently report `original_bytes_stay_in_children=False` and no child-boundary stream mapping. This is disclosed by its framing policy and validation fields. It must not be passed to the two-child P4 path merely because its aggregate target matches; only the pinned construction currently asserts the required per-child preservation. General requested per-child target vectors are not implemented by this scalar-target API.
3. **Per-entry synthesis tests.** Current tests exercise inventory across several native types, but focused solver synthesis should cover every advertised G20/G30 variation, both permitted flags where applicable, and unflagged zero-value encoding. The tests currently emphasize G1V2, G20V1 and G30V4 construction choices.
4. **Boundary-focused status tests.** Add the finding's malformed-option cases, a valid extension with `max_headers=0`, reserved endpoints at 255/256 and 65535, and exact frame/CRC thresholds immediately below/at/above a boundary. Existing tests cover several boundaries but do not constitute exhaustive coverage of every declared bound.
5. **Independent acceptance gates remain open.** The planner builds and validates using the existing `dnp3_std` module. That checker is independent of the historical P4 implementation, but shared serialization/checker code is not independent receiver acceptance. An unchanged real receiver, supported error dispositions, TCP progress, compiler resources and model timing/state gates remain required.

## Frozen identity and scope

| File | SHA-256 |
|---|---|
| `padding_planner.py` | `97c52f8f5179757d4f1f655f2d24158b5fd269c7cd53c51247e731444c184a05` |
| `test_padding_planner.py` | `3ad310eae2848be6aa618eaf614b7535d2a9045d6f9a14a96a8b71ffa479b9bc` |
| `split_fixture.py` | `0e38af2db094ddf4bf5fb64d0a129723d9ccdca4431fcc63f797e3559ab45c0b` |

The review applies to these identities. No hardware traffic, receiver run, P4 compilation or deployment was performed as part of this review. No commit was made.

## Follow-up: retained fresh enumeration on the validation fix

The earlier 98-target statement above came from an ad hoc exploratory command whose console output was not saved as a standalone evidence artifact. It should not be treated as a retained qualification log. The finite construction space was recoverable from the command, and is now implemented in `lin/review_planner_enumeration.py`. The following is a **fresh second run**, not a reconstruction of that earlier log.

Reviewed revised planner SHA-256: `ead62712d95074e9873fd26fe5e8874312f9c34f2fdaf9f65fe6a558999b1931`. Fresh command from the isolated workspace:

```text
python3 lin/review_planner_enumeration.py
```

The actual Windows interpreter, complete command, working directory, timestamp and Python version are recorded in `evidence/planner_review_02/enumeration.json`. The harness hashes all nine source/fixture inputs before and after the run and refuses a planner identity different from the explicitly selected review version. Sources were unchanged during the run.

The first finite case reserves [128,130], starts from a 35-byte response and checks all exact targets 36 through 84. Its Cartesian product examines 38,475 combinations and admits 306 constructions within the combined point/header bounds. The second reserves [256,258], starts from a 39-byte response and checks targets 40 through 88; it examines 1,372 combinations and admits 69 constructions. Each case permits G1V2, G20V1 and G30V4, has G1V2 and G20V1 in the native response, and permits one contiguous extension per type, at most two appended headers and at most three synthetic points. The two permitted qualifier widths and ascending per-type reserved allocation are explicit.

Result: **98 exact target comparisons, zero mismatches**. For every target, the retained JSON records the expected status, expected ranked wire image, actual status and actual wire image, rather than only a pass count. The harness also runs the revised unit suite and retains its console at `evidence/planner_review_02/unit_tests.console.log`: **21 tests passed**, exit code 0. Re-running the finding's three malformed-option inputs now returns `unsupported` for each, as intended.

Candidate generation and ranking in this harness are separate from the planner's DP. Canonical framing is shared with the existing test helpers and `dnp3_std`; this is not an independent protocol serializer, receiver-acceptance test, exhaustive maximum-bound search, TCP-progress test or P4 qualification. The earlier catalogue/index-policy and generalized-per-child scope questions remain unchanged.
