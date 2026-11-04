"""Fresh, retained finite planner review; no hardware or receiver qualification.

This enumerates the same bounded extension/append space explored in the first
review. Candidate generation/ranking is separate from the planner's DP. It uses
the existing test helpers for canonical framing, so it is not an independent
protocol encoder or a proof beyond these inputs and bounds.
"""
import argparse
from datetime import datetime, timezone
import hashlib
import itertools
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path[:0] = [str(HERE), str(ROOT / 'scripts/model')]
import padding_planner as planner
from test_padding_planner import object_bytes, encode_app

PLANNER_SHA = 'ead62712d95074e9873fd26fe5e8874312f9c34f2fdaf9f65fe6a558999b1931'   # review_02 pin; review_03 passes --expected-planner-sha256
WIDTHS = {(1, 2): 1, (20, 1): 5, (30, 4): 2}
EXISTING = ((1, 2), (20, 1))
TYPES = tuple(WIDTHS)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def header(gv, qualifier, first, last):
    width = qualifier + 1
    return bytes([*gv, qualifier]) + first.to_bytes(width, 'little') + last.to_bytes(width, 'little')


def options(gv, first):
    """Every per-type allocation within <=3 points and <=2 extra headers."""
    result = []
    for extension in range(4 if gv in EXISTING else 1):
        for extension_q in ((0, 1) if extension else (None,)):
            if extension and extension_q == 0 and first + extension - 1 > 255:
                continue
            for extra_headers in range(3):
                for counts in itertools.product(range(1, 4), repeat=extra_headers):
                    points = extension + sum(counts)
                    if points > 3:
                        continue
                    for qualifiers in itertools.product((0, 1), repeat=extra_headers):
                        blocks, start = [], first + extension
                        for count, q in zip(counts, qualifiers):
                            if q == 0 and start + count - 1 > 255:
                                break
                            blocks.append(header(gv, q, start, start + count - 1) + bytes(WIDTHS[gv] * count))
                            start += count
                        else:
                            result.append((extension, extension_q, blocks, points, extra_headers))
    return result


def expected_constructions(first):
    """Exhaustive Cartesian product, independent of planner search/pruning."""
    native_qualifier = 0 if first == 128 else 1
    native_objects = [object_bytes(gv, start=first - 1, qualifier=native_qualifier) for gv in EXISTING]
    native_app = bytes.fromhex('c0810000') + b''.join(native_objects)
    native = encode_app(native_app)
    expected, examined, admitted = {}, 0, 0
    for choices in itertools.product(*(options(gv, first) for gv in TYPES)):
        examined += 1
        points, headers = sum(c[3] for c in choices), sum(c[4] for c in choices)
        if points > 3 or headers > 2 or not points:
            continue
        admitted += 1
        app, new_types, blocks = native_app[:4], 0, []
        for gv, choice in zip(TYPES, choices):
            extension, extension_q, appended, count, _ = choice
            blocks.extend(appended)
            if gv in EXISTING:
                raw = object_bytes(gv, start=first - 1, qualifier=native_qualifier)
                if extension:
                    old_header_bytes = 3 + 2 * (native_qualifier + 1)
                    raw = (header(gv, extension_q, first - 1, first + extension - 1)
                           + raw[old_header_bytes:] + bytes(WIDTHS[gv] * extension))
                app += raw
            elif count:
                new_types += 1
        app += b''.join(sorted(blocks))
        output = encode_app(app)
        # All these candidates occupy one canonical frame, fixing frame count.
        score = (new_types, headers, points, app)
        previous = expected.get(len(output))
        if previous is None or score < previous[0]:
            expected[len(output)] = (score, output)
    return native, expected, examined, admitted


def run_case(first):
    native, expected, examined, admitted = expected_constructions(first)
    records = []
    for target in range(len(native) + 1, len(native) + 50):
        actual = planner.plan_padding(native, target, permitted_types=TYPES,
                                      reserved_range=(first, first + 2), max_points=3, max_headers=2)
        winner = expected.get(target)
        expected_status = 'valid' if winner else 'unreachable'
        actual_hex = actual.get('output_hex')
        exact_match = (actual['status'] == expected_status
                       and (winner is None or actual_hex == winner[1].hex()))
        records.append(dict(target=target, expected_status=expected_status,
                            actual_status=actual['status'], exact_match=exact_match,
                            expected_output_hex=winner[1].hex() if winner else None,
                            actual_output_hex=actual_hex,
                            expected_score=([*winner[0][:3], winner[0][3].hex()] if winner else None),
                            actual_objective=actual.get('objective'), actual_reason=actual.get('reason')))
    return dict(reserved_range=[first, first + 2], native_hex=native.hex(),
                native_sha256=hashlib.sha256(native).hexdigest(), native_octets=len(native),
                allowed_types=[list(gv) for gv in TYPES], existing_types=[list(gv) for gv in EXISTING],
                point_widths={str(gv): width for gv, width in WIDTHS.items()},
                qualifiers=[0, 1], max_points=3, max_additional_headers=2,
                max_extensions_per_type=1, max_app_bytes=2048, max_frames=9, padding_octet=0,
                target_interval_inclusive=[len(native) + 1, len(native) + 49],
                cartesian_combinations_examined=examined, admitted_constructions=admitted,
                oracle_reachable_encoded_sizes=sorted(expected), target_results=records)


CATALOGUE_WIDTHS = {gv: size for gv, (size, _flagged) in planner.CATALOGUE.items()}


def prefix_expected(native, max_points=256):
    """Independent brute force of the switch prefix placement (<= 2 range headers, qualifiers 0/1).

    Built here without the planner's search: every per-type range combination, the prefix geometry from DNP3 frame
    lengths, the bytes from the framing rule (prefix frame + native continuation whose 4 application-header octets
    are the last 4 synthetic octets), and the procedure's ranking (new types, headers, points, encoding)."""
    std = planner.std
    frames = planner.split_frames(native)
    head, user0 = std.deframe(frames[0])
    app = std.reassemble(frames)[0][0][0]
    existing = {(o['group'], o['variation']) for o in planner.inventory(native)['objects']}
    best = {}

    def headers_for(gv, q, start, count):
        return header(gv, q, start, start + count - 1)

    def candidates():
        types = sorted(CATALOGUE_WIDTHS)
        for gv in types:                                    # one header
            for q in (0, 1):
                for n in range(1, max_points + 1):
                    if q == 0 and 1024 + n - 1 > 255:
                        break
                    yield [(gv, q, 1024, n)]
        for gv1 in types:                                   # two headers
            for gv2 in types:
                for q1 in (0, 1):
                    for q2 in (0, 1):
                        for n1 in range(1, max_points):
                            s1 = 1024
                            s2 = 1024 + n1 if gv2 == gv1 else 1024
                            for n2 in range(1, max_points - n1 + 1):
                                if (q1 == 0 and s1 + n1 - 1 > 255) or (q2 == 0 and s2 + n2 - 1 > 255):
                                    break
                                yield [(gv1, q1, s1, n1), (gv2, q2, s2, n2)]

    for spec in candidates():
        blocks = sorted(headers_for(gv, q, start, n) + bytes(CATALOGUE_WIDTHS[gv] * n) for gv, q, start, n in spec)
        last_data = CATALOGUE_WIDTHS[spec[0][0]] * spec[0][3] if len(spec) == 1 else None
        synthetic = b''.join(blocks)
        # the final block (after sorting) must carry >= 4 data octets for the native header slot
        last = blocks[-1]
        last_header = 5 if last[2] == 0 else 7
        if len(last) - last_header < 4:
            continue
        prefix_user = len(synthetic) + 1
        if prefix_user > 250:
            continue
        prefix = std.frame(head[:2] + bytes([5 + prefix_user]) + head[3:], bytes([0x40 | (user0[0] & 63)]) + app[:4] + synthetic[:-4])
        cont = std.frame(head, bytes([(user0[0] & 0x80) | (((user0[0] & 63) + 1) & 63)]) + synthetic[-4:] + user0[5:])
        output = prefix + cont
        if (len(output) - len(native)) % 2:
            continue                                       # the switch's even-shift rule
        new_types = len({gv for gv, *_ in spec if gv not in existing})
        score = (new_types, len(spec), sum(n for *_, n in spec), app[:4] + synthetic + app[4:])
        old = best.get(len(output))
        if old is None or score < old[0]:
            best[len(output)] = (score, output)
    return best


def prefix_case(name, native):
    expected = prefix_expected(native)
    records = []
    for target in range(len(native) + 1, len(native) + 261):
        actual = planner.plan_padding(native, target, placement='prefix', max_headers=2)
        winner = expected.get(target)
        status = 'valid' if winner else 'unreachable'
        exact = actual['status'] == status and (winner is None or actual.get('output_hex') == winner[1].hex())
        records.append(dict(target=target, expected_status=status, actual_status=actual['status'], exact_match=exact,
                            expected_insertion_score=list(winner[0][:3]) if winner else None,
                            actual_objective=actual.get('objective'), actual_reason=actual.get('reason')))
    return dict(shape=name, native_octets=len(native), native_sha256=hashlib.sha256(native).hexdigest(),
                placement='prefix', max_additional_headers=2, max_points=256, qualifiers=[0, 1],
                target_interval_inclusive=[len(native) + 1, len(native) + 260],
                oracle_reachable_sizes=len(expected), target_results=records)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output-dir', type=Path, default=ROOT / 'evidence/planner_review_02')
    parser.add_argument('--expected-planner-sha256', default=PLANNER_SHA)
    args = parser.parse_args()
    inputs = ['lin/padding_planner.py', 'lin/test_padding_planner.py', 'lin/review_planner_enumeration.py',
              'scripts/model/dnp3_std.py', 'scripts/model/read_policy_expect.py',
              'tests/fixtures/vectors/constants_two_read_relay.json',
              'tests/fixtures/vectors/constants_two_read_relay_online.json',
              'tests/fixtures/vectors/two_read_templates_relay.json',
              'evidence/archive/read_complete_01__vectors__segmented_vectors.json']
    before = {name: sha(ROOT / name) for name in inputs}
    if before['lin/padding_planner.py'] != args.expected_planner_sha256:
        raise SystemExit('planner identity differs from the explicitly selected review version')
    cases = [run_case(first) for first in (128, 256)]
    templates = json.loads((ROOT / 'tests/fixtures/vectors/two_read_templates_relay.json').read_text())
    relay = list(templates['variants'].values())[0]['classes']
    cases += [prefix_case(name, bytes.fromhex(item['native'])) for name, item in relay.items()]
    test_command = [sys.executable, str(HERE / 'test_padding_planner.py')]
    tests = subprocess.run(test_command, cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    after = {name: sha(ROOT / name) for name in inputs}
    failures = [dict(case=i, **result) for i, case in enumerate(cases)
                for result in case['target_results'] if not result['exact_match']]
    status = 'PASS' if not failures and before == after and tests.returncode == 0 else 'FAIL'
    args.output_dir.mkdir(parents=True, exist_ok=True)
    report = dict(schema='lin-planner-review-02-finite-enumeration-v1', status=status,
                  run_kind='Fresh second run; not a reconstruction of a prior log',
                  created_utc=datetime.now(timezone.utc).isoformat(), hardware=False,
                  command=[sys.executable, *sys.argv], working_directory=str(Path.cwd()),
                  python_version=sys.version, source_sha256_before=before, source_sha256_after=after,
                  sources_unchanged=before == after, target_checks=sum(len(c['target_results']) for c in cases),
                  failures=failures, cases=cases,
                  unit_tests=dict(command=test_command, working_directory=str(ROOT),
                                  exit_code=tests.returncode, console='unit_tests.console.log'),
                  scope='Finite independent candidate enumeration/ranking; canonical framing is shared with existing test helpers. No receiver, TCP progress, P4, hardware or global optimality qualification.')
    (args.output_dir / 'unit_tests.console.log').write_text(tests.stdout, encoding='utf-8')
    (args.output_dir / 'enumeration.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    print(json.dumps(dict(status=status, target_checks=report['target_checks'], failures=len(failures),
                         sources_unchanged=before == after, unit_tests_exit_code=tests.returncode,
                         report=str(args.output_dir / 'enumeration.json'))))
    return 0 if status == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
