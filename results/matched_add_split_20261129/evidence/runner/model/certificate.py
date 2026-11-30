"""Build the matched SDK receipt from two completed model runs and their wire witnesses."""

import argparse
import json
from pathlib import Path
import shutil

from qualified import PLAN, mutate_fixture, qualify, read, sha, validate_case
from matched_probe import legacy
from verify_integrity import capture_scope, reassemble, verify_teardown


def verify_native_capture(observations, relay):
    record = read(observations)
    rows = record["rows"]
    if (record["relay"] != relay or record["arm"] != "native" or not record["ok"]
            or len(rows) != 5 or not 1024 <= record["master_port"] <= 65535):
        raise ValueError("Expected a successful five-READ native capture for " + relay)
    sent, received, _, problems = capture_scope(observations.parent, record["master_port"],
                                               legacy.RELAY_IPS[relay])
    requests, _, client_base, _ = reassemble(sent)
    responses, _, server_base, _ = reassemble(received)
    _, teardown_problems = verify_teardown(sent, received, client_base, server_base)
    if (problems or teardown_problems or
            requests != b"".join(legacy.integrity_read_frame(i) for i in range(5)) or
            requests != b"".join(bytes.fromhex(row["request_hex"]) for row in rows) or
            responses != b"".join(bytes.fromhex(row["response_hex"]) for row in rows)):
        raise ValueError("Native fixture bytes differ from the hardware capture for " + relay)


def build_certificate(build, capture_root, run_dirs, destination):
    if destination.exists():
        raise FileExistsError(destination)
    manifest_path = build/'compile_local/manifest.json'
    inputs = build/'response_only.inputs.json'
    decision_register = read(inputs)['matched_integrity']['decision_register']
    candidate = dict(source_sha256=sha(build/'response_only.p4'), inputs_sha256=sha(inputs),
                     manifest_sha256=sha(manifest_path), pins=read(manifest_path)['artifact_sha256'])
    cases, evidence, sources = [], [], []
    for relay, directory in zip(('sel751','sel787'), run_dirs):
        report_path = directory/'matched_model_report.json'
        report = read(report_path)
        meta, summary = report['meta'], report['summary']
        observations = capture_root/relay/'evidence/observations.json'
        native_capture = capture_root/relay/'evidence/integrity.pcap'
        verify_native_capture(observations, relay)
        if (meta['hardware'] is not False or meta['relay'] != relay or summary['failed']
                or summary['total'] != summary['passed'] or summary['total'] != len(report['cases'])
                or any(c['ok'] is not True for c in report['cases'])
                or meta['source_sha256'] != candidate['source_sha256']
                or meta['inputs_sha256'] != candidate['inputs_sha256']
                or meta['decision_register'] != decision_register
                or meta['compiler_artifact_sha256'] != candidate['pins']
                or meta['binding']['compile_manifest_sha256'] != candidate['manifest_sha256']
                or meta['binding'] != read(directory/'model_config_binding.json')
                or meta['native_observations_sha256'] != sha(observations)
                or meta['driver_sha256'] != sha(Path(__file__).with_name('model_witness.py'))):
            raise ValueError('SDK transport evidence or build pins failed for ' + relay)
        observed_cases = report['sdk_cases']
        if [(c['method'],c['sequence']) for c in observed_cases] != list(PLAN):
            raise ValueError('Incomplete SDK branch and random-slot probes for ' + relay)
        originals = read(observations)['rows']
        for case in observed_cases:
            tag, outcome = validate_case(case)
            native = originals[case['sequence']]['response_hex']
            method = case['method']
            if method in ('changed_single','changed_split','guard_miss'):
                native = mutate_fixture(bytes.fromhex(native), relay, method).hex()
            if (tag != relay or case['request_hex'] != originals[case['sequence']]['request_hex']
                    or case['native_wire_hex'] != native
                    or (case['method']=='guard_miss') != (outcome=='native_bypass')
                    or (method in ('forced_single','changed_single') and outcome != 'single')
                    or (method in ('forced_split','changed_split') and outcome != 'split')):
                raise ValueError('Model input or outcome differs from the linked fixture')
        for path in (report_path, directory/'session.log', directory/'model_config_binding.json',
                     observations, native_capture):
            relative = Path('sdk_evidence')/relay/path.name
            evidence.append(dict(path=relative.as_posix(), sha256=sha(path)))
            sources.append((path, destination.parent/relative))
        cases.extend(observed_cases)
    doc = dict(schema='live-matched-integrity-sdk-v1',passed=True,hardware=False,candidate=candidate,
               sdk_cases=cases,model_evidence=evidence)
    for source, copy in sources:
        copy.parent.mkdir(parents=True, exist_ok=True)
        if copy.exists():
            if sha(copy) != sha(source):
                raise FileExistsError('Existing SDK evidence differs at ' + str(copy))
        else:
            with source.open('rb') as original, copy.open('xb') as archive:
                shutil.copyfileobj(original, archive)
    temporary = destination.with_name('.' + destination.name + '.tmp')
    try:
        with temporary.open('x',encoding='utf-8') as stream:
            json.dump(doc, stream, indent=2)
            stream.write('\n')
        qualify(build, temporary)
        temporary.rename(destination)
    finally:
        temporary.unlink(missing_ok=True)
    return doc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ('build','native','sel751','sel787','output'):
        parser.add_argument('--' + arg, required=True, type=Path)
    args = parser.parse_args()
    doc = build_certificate(args.build,args.native,(args.sel751,args.sel787),args.output)
    print(f"{len(doc['sdk_cases'])} SDK response witnesses passed")


if __name__ == '__main__':
    main()
