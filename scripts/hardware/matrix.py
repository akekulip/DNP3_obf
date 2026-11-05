#!/usr/bin/env python3
"""Prepare one current 10-block, 2,440-exchange matrix; run it through the existing supervisor."""
import argparse
import copy
from contextlib import nullcontext
import hashlib
import json
import os
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CODE_ROOT = Path(__file__).resolve().parents[2]          # the repo whose profile.py packaged the build's constants
sys.path[:0] = [str(HERE), str(HERE.parent / 'checks')]
import campaign_base
import checks
import diag_mirror_sessions
import evaluation_campaign
import freeze_gate
import relay_check


DEFINITIONS = {'qualification': dict(file='lab.json', blocks=10, exchanges=2440),
               'evaluation': dict(file='lab_eval.json', blocks=64, exchanges=49408),
               'recovery': dict(file='lab_recovery.json', blocks=3, exchanges=396)}
# One campaign per recovery condition: the controller stops a campaign at a failed block, and a reproduced CROB
# TIMEOUT in one condition must not leave the other predetermined conditions unexecuted.
RECOVERY_BLOCKS = {'recovery_r1': 'r1_d20_combined', 'recovery_r2': 'r2_d20_size_only', 'recovery_r3': 'r3_d5_combined'}
DEFINITIONS.update({name: dict(file='lab_recovery.json', blocks=1, exchanges=132) for name in RECOVERY_BLOCKS})
# One campaign per registered D3/E2 diagnostic-mirror block (results/analysis/diag_mirror_d3/DESIGN.json), for the same
# reason; only the declared diagnostic build named by the definition file's build_label may prepare them
# (diagnostic_contract): c72_diag_mirror for lab_diag.json (historical), c74_diag_mirror for lab_diag_c74.json.
DIAG_BLOCKS = {'diag_d3_on': 'd3_mirror_on_d20', 'diag_d3_off': 'd3_mirror_off_d20',
               'diag_e2_first': 'e2_first_request_d20'}
DEFINITIONS.update({name: dict(file='lab_diag.json', blocks=1, exchanges=exchanges, diagnostic=True)
                    for name, exchanges in (('diag_d3_on', 1544), ('diag_d3_off', 1544), ('diag_e2_first', 256))})
# E4b SELECT without OPERATE (results/analysis/e4b_select_only/DESIGN.json): 6 trials x (20 READ + 4 SELECT)
DEFINITIONS['e4b_select_only'] = dict(file='lab_e4b.json', blocks=1, exchanges=144)
# Strict-cycle c72 baseline (results/analysis/strict_cycle/DESIGN.json), one campaign per D: 4 trials x 32 cycles of
# [READ mixed, SELECT, OPERATE, READ integrity] = 4 x (64 READ + 32 SELECT + 32 OPERATE)
STRICT_BLOCKS = {'strict_cycle_c72_d20': 'strict_cycle_d20_combined', 'strict_cycle_c72_d5': 'strict_cycle_d5_combined'}
DEFINITIONS.update({name: dict(file='lab_strict_cycle.json', blocks=1, exchanges=512) for name in STRICT_BLOCKS})
# Combined-arm connection-start baseline on c72_diag_mirror (results/analysis/diag_mirror_d3/DESIGN_e2_combined.json):
# the e2_first_request_d20 shape with the combined arm, 32 trials x 8 READs
DIAG_BLOCKS['diag_e2_combined'] = 'e2_combined_first_request_d20'
DEFINITIONS['diag_e2_combined'] = dict(file='lab_diag.json', blocks=1, exchanges=256, diagnostic=True)
# c74 focused confirmation (results/analysis/c74_confirmation/DESIGN.json): the c72 shapes above, unchanged except the
# block ids and master ports, one campaign per block. The non-diagnostic ones are prepared with the canonical build
# (c74; the freeze admits only the canonical source); the diagnostic ones only with c74_diag_mirror.
STRICT_BLOCKS.update({'strict_cycle_c74_d20': 'strict_cycle_d20_combined_c74',
                      'strict_cycle_c74_d5': 'strict_cycle_d5_combined_c74'})
DEFINITIONS.update({name: dict(file='lab_strict_cycle_c74.json', blocks=1, exchanges=512)
                    for name in ('strict_cycle_c74_d20', 'strict_cycle_c74_d5')})
C74_DIAG_BLOCKS = {'diag_e2_combined_c74': 'e2_combined_first_request_d20_c74',
                   'diag_e2_off_c74': 'e2_off_first_request_d20_c74'}
DIAG_BLOCKS.update(C74_DIAG_BLOCKS)
DEFINITIONS.update({name: dict(file='lab_diag_c74.json', blocks=1, exchanges=256, diagnostic=True)
                    for name in C74_DIAG_BLOCKS})
C74_RECOVERY_BLOCKS = {'recovery_c74_r1': 'r1_d20_combined_c74', 'recovery_c74_r2': 'r2_d20_size_only_c74',
                       'recovery_c74_r3': 'r3_d5_combined_c74'}
RECOVERY_BLOCKS.update(C74_RECOVERY_BLOCKS)
DEFINITIONS.update({name: dict(file='lab_recovery_c74.json', blocks=1, exchanges=132) for name in C74_RECOVERY_BLOCKS})
SELECT_ONLY = ('e4b_select_only', 'e4b_select_only_c74', 'e4b_select_only_c75')
# b13, both profiled relays, READ only (scripts/hardware/lab_b13_two_relay.json): DRAFT for Philip's approval, not run
DEFINITIONS['b13_two_relay_read'] = dict(file='lab_b13_two_relay.json', blocks=10, exchanges=1304)
# b13 two-relay evaluation (scripts/hardware/lab_b13_two_relay_eval.json), approved 5 Nov: 16 repetitions, READ only
DEFINITIONS['b13_two_relay_eval'] = dict(file='lab_b13_two_relay_eval.json', blocks=128, exchanges=33280)
# its continuation (Philip, 5 Nov): _01 stopped after block 77 on an unrelated port; blocks e079-e128 unchanged
DEFINITIONS['b13_two_relay_eval_cont'] = dict(file='lab_b13_two_relay_eval_cont.json', blocks=50, exchanges=13000)
DEFINITIONS['e4b_select_only_c74'] = dict(file='lab_e4b_c74.json', blocks=1, exchanges=144)
# c75 confirmation (results/analysis/c75_confirmation/DESIGN.json): the same eight shapes on c75 (c72 plus the request
# retries only), new block ids and master ports; the recovery entries also declare their expected recovery outcome.
STRICT_BLOCKS.update({'strict_cycle_c75_d20': 'strict_cycle_d20_combined_c75',
                      'strict_cycle_c75_d5': 'strict_cycle_d5_combined_c75'})
DEFINITIONS.update({name: dict(file='lab_strict_cycle_c75.json', blocks=1, exchanges=512)
                    for name in ('strict_cycle_c75_d20', 'strict_cycle_c75_d5')})
C75_DIAG_BLOCKS = {'diag_e2_combined_c75': 'e2_combined_first_request_d20_c75',
                   'diag_e2_off_c75': 'e2_off_first_request_d20_c75'}
DIAG_BLOCKS.update(C75_DIAG_BLOCKS)
DEFINITIONS.update({name: dict(file='lab_diag_c75.json', blocks=1, exchanges=256, diagnostic=True)
                    for name in C75_DIAG_BLOCKS})
C75_RECOVERY_BLOCKS = {'recovery_c75_r1': 'r1_d20_combined_c75', 'recovery_c75_r2': 'r2_d20_size_only_c75',
                       'recovery_c75_r3': 'r3_d5_combined_c75'}
RECOVERY_BLOCKS.update(C75_RECOVERY_BLOCKS)
DEFINITIONS.update({name: dict(file='lab_recovery_c75.json', blocks=1, exchanges=132) for name in C75_RECOVERY_BLOCKS})
DEFINITIONS['e4b_select_only_c75'] = dict(file='lab_e4b_c75.json', blocks=1, exchanges=144)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def expand_evaluation(spec):
    """Repeat the reference block per D: D cycles block by block, arm order rotates per repetition."""
    base = json.loads((HERE / spec['base']).read_text())
    template = next(block for block in base['blocks'] if block['id'] == spec['template'])
    arms, d_values, blocks = template['arms'], spec['d_ms'], []
    for index in range(len(d_values) * spec['blocks_per_d']):
        d_ms, repetition = d_values[index % len(d_values)], index // len(d_values)
        block = copy.deepcopy(template)
        block['id'] = 'e%02d_d%d_r%02d' % (index + 1, d_ms, repetition + 1)
        block['config']['timing_params_ns']['gap'] = d_ms * 1000000
        shift = repetition % len(arms)
        block['arms'] = copy.deepcopy(arms[shift:] + arms[:shift])
        blocks.append(block)
    return dict(common=base['common'], blocks=blocks)


def expand_recovery(spec):
    """Repeat the reference loss block per condition: only D, the arm, the loss preset and the master ports change."""
    base = json.loads((HERE / spec['base']).read_text())
    template = next(block for block in base['blocks'] if block['id'] == spec['template'])
    blocks = []
    for condition in spec['blocks']:
        block = copy.deepcopy(template)
        block['id'] = condition['id']
        block['config']['timing_params_ns']['gap'] = condition['d_ms'] * 1000000
        block['config']['loss']['presets'] = {spec['preset']: copy.deepcopy(spec['entries'])}
        block['arms'] = [copy.deepcopy(condition['arm'])]
        block['traffic']['master_port_range'] = copy.deepcopy(condition['master_port_range'])
        block['arguments'] = ['--loss', spec['preset']]
        blocks.append(block)
    return dict(common=base['common'], blocks=blocks)


def expand_diag(spec):
    """The reference block at one D per registered diagnostic block: only the arms, the trial counts, the READ count
    and SBO, the master ports and the mirror state change."""
    base = json.loads((HERE / spec['base']).read_text())
    template = next(block for block in base['blocks'] if block['id'] == spec['template'])
    arms = {arm['name']: arm for arm in template['arms']}
    blocks = []
    for condition in spec['blocks']:
        if condition['diag_mirror'] not in ('on', 'off') or not set(condition['arms']) <= set(arms):
            raise ValueError('diagnostic block %s needs mirror state on/off and template arms' % condition['id'])
        block = copy.deepcopy(template)
        block['id'] = condition['id']
        block['diag_mirror'] = condition['diag_mirror']
        block['config']['timing_params_ns']['gap'] = spec['d_ms'] * 1000000
        block['config']['trials']['trials_per_arm'] = condition['trials_per_arm']
        if 'reads_per_trial' in condition:
            block['config']['trials']['reads_per_trial'] = condition['reads_per_trial']
        if condition.get('run_sbo') is False:
            block['traffic']['run_sbo'] = False
            block['traffic'].pop('sbo_cycles', None)
        block['arms'] = [copy.deepcopy(arms[name]) for name in condition['arms']]
        block['traffic']['master_port_range'] = copy.deepcopy(condition['master_port_range'])
        blocks.append(block)
    return dict(common=base['common'], blocks=blocks,
                diag=dict(capture_interface=spec['capture_interface'], build_label=spec['build_label']))


def expand_select_only(spec):
    """The reference block as plain trials (loss preset removed) per registered E4b condition: only D, the arm, the
    trial and READ counts, the SBO cycles with sbo_select_only and the master ports change."""
    base = json.loads((HERE / spec['base']).read_text())
    template = next(block for block in base['blocks'] if block['id'] == spec['template'])
    blocks = []
    for condition in spec['blocks']:
        if condition.get('sbo_select_only') is not True or not condition.get('sbo_cycles'):
            raise ValueError('E4b block %s needs sbo_cycles with sbo_select_only true' % condition['id'])
        block = copy.deepcopy(template)
        block['id'] = condition['id']
        block['config']['timing_params_ns']['gap'] = condition['d_ms'] * 1000000
        block['config']['trials'] = dict(reads_per_trial=condition['reads_per_trial'],
                                         trials_per_arm=condition['trials_per_arm'])
        block['config']['loss']['presets'] = {}
        block['arms'] = [copy.deepcopy(condition['arm'])]
        block['traffic'].update(sbo_cycles=condition['sbo_cycles'], sbo_select_only=True,
                                master_port_range=copy.deepcopy(condition['master_port_range']))
        block['arguments'] = []
        blocks.append(block)
    return dict(common=base['common'], blocks=blocks)


def expand_two_relay_read(spec):
    """Each listed lab.json block for one relay, in the listed (A-B-B-A) order, READ only: SBO off, everything else
    the template's. The block id is the template id with the relay's label; the block names the relay's device."""
    base = json.loads((HERE / spec['base']).read_text())
    templates = {block['id']: block for block in base['blocks']}
    blocks = []
    for condition in spec['blocks']:
        block = copy.deepcopy(templates[condition['template']])
        if block['tool'] != 'campaign' or block['arguments']:
            raise ValueError('READ-only block %s needs a plain campaign template' % condition['template'])
        block['id'] = '%s_%s' % (condition['template'], condition['device'].lower().replace('-', ''))
        block['device'] = spec['devices'][condition['device']]
        block['traffic']['run_sbo'] = False
        block['traffic'].pop('sbo_cycles', None)
        blocks.append(block)
    return dict(common=base['common'], blocks=blocks)


def expand_two_relay_evaluation(spec):
    """c72's evaluation blocks (expand_evaluation: D cycles, arm order rotates per repetition) as time-matched pairs,
    one block per relay, READ only. Pair (repetition r, D index i) runs order[0] first when r - 1 + i is even
    (results/analysis/two_device_design, power_two_device.block_order); ids eNNN_dD_rRR; the device is in the block."""
    base = json.loads((HERE / spec['evaluation']).read_text())
    c72 = {(b['config']['timing_params_ns']['gap'] // 1000000, int(b['id'].rsplit('_r', 1)[1])): b
           for b in expand_evaluation(base)['blocks']}
    common = json.loads((HERE / base['base']).read_text())['common']
    blocks = []
    for r in range(1, base['blocks_per_d'] + 1):
        for i, d_ms in enumerate(base['d_ms']):
            for name in (spec['order'] if (r - 1 + i) % 2 == 0 else spec['order'][::-1]):
                block = copy.deepcopy(c72[(d_ms, r)])
                block['id'] = 'e%03d_d%d_r%02d' % (len(blocks) + 1, d_ms, r)
                block['device'] = spec['devices'][name]
                block['traffic']['run_sbo'] = False
                block['traffic'].pop('sbo_cycles', None)
                blocks.append(block)
    return dict(common=common, blocks=blocks[spec.get('first_block', 1) - 1:])      # a continuation keeps the ids


def expand_strict_cycle(spec):
    """The reference block as plain trials per registered strict-cycle condition: only D, the arm, the trial and READ
    counts, the SBO cycles with sbo_strict_cycle and the master ports change."""
    base = json.loads((HERE / spec['base']).read_text())
    template = next(block for block in base['blocks'] if block['id'] == spec['template'])
    blocks = []
    for condition in spec['blocks']:
        if condition.get('sbo_strict_cycle') is not True or condition['reads_per_trial'] != 2 * condition['sbo_cycles']:
            raise ValueError('strict-cycle block %s needs sbo_strict_cycle true and reads_per_trial == 2 x sbo_cycles'
                             % condition['id'])
        block = copy.deepcopy(template)
        block['id'] = condition['id']
        block['config']['timing_params_ns']['gap'] = condition['d_ms'] * 1000000
        block['config']['trials'] = dict(reads_per_trial=condition['reads_per_trial'],
                                         trials_per_arm=condition['trials_per_arm'])
        block['arms'] = [copy.deepcopy(condition['arm'])]
        block['traffic'].update(sbo_cycles=condition['sbo_cycles'], sbo_strict_cycle=True,
                                master_port_range=copy.deepcopy(condition['master_port_range']))
        block['arguments'] = []
        blocks.append(block)
    return dict(common=base['common'], blocks=blocks)


def diagnostic_contract(build, source_hash, declared):
    """The diag_mirror fields of every diagnostic block config, only from a build the freeze gate admits as the
    declared diagnostic build: its compiled copy port, the registered capture interface and label, its source."""
    if not freeze_gate.declared_diagnostic(build):
        raise ValueError('a diagnostic definition needs the declared diagnostic build %s; %s has no %s'
                         % (declared['build_label'], build, freeze_gate.DIAG_IDENTITY))
    problems = freeze_gate.diagnostic_problems(build, source_hash)
    if build.name != declared['build_label']:
        problems.append('build %s is not the registered diagnostic build %s' % (build.name, declared['build_label']))
    constants = {}
    if not problems:
        try:
            constants = diag_mirror_sessions.load(build)
            problems += diag_mirror_sessions.validate(constants)
        except (OSError, ValueError) as error:
            problems.append('diagnostic constants unreadable: %s' % error)
    if problems:
        raise ValueError('diagnostic build refused: ' + '; '.join(problems))
    return dict(copy_port=constants['copy_port'], capture_interface=declared['capture_interface'],
                build_label=declared['build_label'], source_sha256=source_hash)


def load_definition(name):
    spec = DEFINITIONS[name]
    definition = json.loads((HERE / spec['file']).read_text())
    if name == 'evaluation':
        definition = expand_evaluation(definition)
    elif name == 'recovery':
        definition = expand_recovery(definition)
    elif name in RECOVERY_BLOCKS:
        full = expand_recovery(definition)
        definition = dict(common=full['common'], blocks=[b for b in full['blocks'] if b['id'] == RECOVERY_BLOCKS[name]])
    elif name in DIAG_BLOCKS:
        full = expand_diag(definition)
        definition = dict(common=full['common'], diag=full['diag'],
                          blocks=[b for b in full['blocks'] if b['id'] == DIAG_BLOCKS[name]])
    elif name in SELECT_ONLY:
        definition = expand_select_only(definition)
    elif name == 'b13_two_relay_read':
        definition = expand_two_relay_read(definition)
    elif name in ('b13_two_relay_eval', 'b13_two_relay_eval_cont'):
        definition = expand_two_relay_evaluation(definition)
    elif name in STRICT_BLOCKS:
        full = expand_strict_cycle(definition)
        definition = dict(common=full['common'], blocks=[b for b in full['blocks'] if b['id'] == STRICT_BLOCKS[name]])
    return definition, spec


def device_read(inputs, device):
    """A device block's READ images, padding points and padding objects: the build's declared shape for each of the
    device's READ natives (servable.declared_shape); the padding object from the device file's switch image header
    (group, variation, qualifier 01, first and last index little-endian), which must agree with that shape."""
    servable = campaign_base.device_servable()
    images, padding, objects = {}, {}, {}
    for cls in ('mixed', 'integrity'):
        native = device['identity']['natives'][cls]['wire_octets']
        shape = servable.declared_shape(inputs['read_shapes'], cls, native)
        header = bytes.fromhex(device['images'][cls]['switch']['block0_synthetic_hex'][:14])
        first, last = int.from_bytes(header[3:5], 'little'), int.from_bytes(header[5:7], 'little')
        if shape is None or header[2] != 1 or [first, last] != shape['padding_indices']:
            raise ValueError('the build declares no READ %s shape for device %s native %d padded as its device file pads'
                             % (cls, device['identity']['ip'], native))
        images[cls], padding[cls] = shape['target'], shape['padding_points']
        objects[cls] = dict(group=header[0], variation=header[1], first=first, last=last)
    return images, padding, objects


def observation_problems(native, device_file, device):
    """A device block's native observation must come from that device: vision_run --device records the device file's
    sha256 and relay IP in the observation's result.json (vision_run.py:113)."""
    try:
        got = json.loads((native.parent / 'result.json').read_text()).get('device') or {}
    except (OSError, ValueError) as error:
        return ['native observation %s unreadable: %s' % (native, error)]
    want = dict(sha256=sha(ROOT / device_file), relay_ip=device['identity']['ip'])
    seen = {key: got.get(key) for key in want}
    return [] if seen == want else ['native observation %s names %s, not device %s %s' % (native, seen, device_file, want)]


def prepare(build, native, output, campaign_id, definition='qualification'):
    """native: the native observation (relay_wire.json) for every block, or {device file: its observation} when the
    definition's blocks name devices (a block without one uses the entry None)."""
    natives = ({k: Path(v).resolve() for k, v in native.items()} if isinstance(native, dict)
               else {None: Path(native).resolve()})
    build, output = map(lambda p: Path(p).resolve(), (build, output))
    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_-]{0,79}', campaign_id):
        raise ValueError('campaign ID must be a safe bounded path component')
    if output.exists():
        raise ValueError('matrix evidence directory already exists; use a new ID')
    definition, spec = load_definition(definition)
    manifest = json.loads((build / 'compile_local/manifest.json').read_text())
    source_hash = sha(build / 'response_only.p4')
    # the READ images and their padding are the build's own (its packaged profile), never another build's constants
    inputs = json.loads((build / 'response_only.inputs.json').read_text())
    read_images = dict(mixed=inputs['read_images']['91'], integrity=inputs['read_images']['134'])
    read_padding = dict(mixed=inputs['read_shapes']['mixed']['padding_points'],
                        integrity=inputs['read_shapes']['full']['padding_points'])
    # the padding object of each class, from the constants file the build was packaged with (G1V2 when the file
    # names none, as c72's does; read_policy_expect.padding_point reads it the same way)
    constants = CODE_ROOT / inputs['policy']['constants_file']
    if sha(constants) != inputs['policy']['constants_sha256']:
        raise ValueError('READ constants differ from the ones the build was packaged with')
    shapes = {s['native_total']: s for s in json.loads(constants.read_text())['shapes'].values()}
    read_padding_objects = {cls: dict(group=shapes[n].get('padding_group', 1), variation=shapes[n].get('padding_variation', 2),
                                      first=shapes[n]['padding_indices'][0], last=shapes[n]['padding_indices'][1])
                            for cls, n in (('mixed', 91), ('integrity', 134))}
    diag = diagnostic_contract(build, source_hash, definition['diag']) if spec.get('diagnostic') else None
    output.mkdir(parents=True)
    configs = output / 'configs'
    configs.mkdir()
    steps, count, paths = [], 0, []
    for block in definition['blocks']:
        if set(block['config']) & {'endpoints','endpoint','ports_map'}:
            raise ValueError('matrix blocks cannot override the fixed reciprocal IP/port binding')
        if set(block['config']) & {'purpose', 'diag_mirror'} or ('diag_mirror' in block) != (diag is not None):
            raise ValueError('only a diagnostic definition, with the admitted diagnostic build, carries the '
                             'diagnostic contract')
        device_file = block.get('device')
        if natives.get(device_file) is None:
            raise ValueError('no native observation for block %s (device %s)' % (block['id'], device_file))
        native = natives[device_file]
        cfg = copy.deepcopy(definition['common'])
        cfg.update(block['config'])
        images, padding, objects = read_images, read_padding, read_padding_objects
        if device_file is not None:     # the block's relay: its endpoint, its READ shapes, its own observation
            cfg = device_config(cfg, device_file)
            device = campaign_base.endpoint_profiles.device_for(cfg)
            problems = observation_problems(native, device_file, device)
            if problems:
                raise ValueError('; '.join(problems))
            images, padding, objects = device_read(inputs, device)
        cfg['traffic'] = block['traffic']
        cfg['evidence_dir'] = 'results/hardware/blocks'
        cfg['arms'] = [dict(arm, build='current') for arm in block['arms']]
        cfg['builds'] = {'current': dict(
            profile='sel751_current', endpoint_profile='sel751', image_len=60,
            control_padding=True, control_timed=True, lifecycle_rearm=True, mirror_fix=True,
            switch_telemetry=False, piggyback_bound=False, timing_contract=cfg['timing_contract'],
            source_sha256=source_hash, read_images=images,
            read_padding=padding, read_padding_objects=objects, allowed_loop_octet_gap={},
            manifest=str((build / 'compile_local/manifest.json').relative_to(ROOT)),
            out_dir=str((build / 'compile_local/out').relative_to(ROOT)),
            hashes={name: manifest['artifact_sha256'][name] for name in campaign_base.BUILD_HASHED},
            sde='/home/decps/Downloads/bf-sde-9.13.2', pcie='0000:04:00.0')}
        cfg['wire_profile'] = dict(tcp_profile='sel751_ts', ipv4_header_octets=20, tcp_header_octets=32,
                                   native_observation=str(native.relative_to(ROOT) if ROOT in native.parents else native),
                                   native_observation_sha256=sha(native))
        cfg['ctl_timing_identity'] = dict(source_sha256=source_hash,
            switch_compile=dict(out_dir=cfg['builds']['current']['out_dir']))
        if diag is not None:
            cfg['purpose'] = 'diagnostic'
            cfg['diag_mirror'] = dict(state=block['diag_mirror'], **diag)
            cfg['ports_map']['stat_ports'] += ',%d' % diag['copy_port']
        path = configs / (block['id'] + '.json')
        path.write_text(json.dumps(cfg, indent=2) + '\n')
        campaign_base.load_config(path)
        run_id = campaign_id + '_' + block['id']
        argv = ['bash', str(HERE / 'run_block_frozen.sh'), str(output / 'freeze.json'),
                block['tool'], str(path), run_id] + block['arguments']
        multiplier = 3 if block['tool'] == 'persistence' or '--scenario' in block['arguments'] else 1
        if '--loss' in block['arguments']:
            multiplier = len(cfg['loss']['presets'][block['arguments'][1]])
        # a plain block runs trials_per_arm cold connections per arm; SELECT/OPERATE follow checks.planned_controls
        # (sbo_count each, 0 without SBO; OPERATE 0 only for a declared select-only plan)
        trials = cfg['trials']['trials_per_arm'] if block['tool'] == 'campaign' and not block['arguments'] else 1
        exchanges = len(cfg['arms']) * trials * multiplier * (cfg['trials']['reads_per_trial'] +
                                                              sum(checks.planned_controls(cfg['traffic']).values()))
        count += exchanges
        steps.append(dict(id=block['id'], kind='block', argv=argv, expected_exchanges=exchanges,
                          run_root=str(ROOT / cfg['evidence_dir'] / run_id)))
        paths.append(path)
    if len(steps) != spec['blocks'] or count != spec['exchanges']:
        raise ValueError('fixed matrix denominator changed: %d blocks, %d exchanges' % (len(steps), count))
    record = dict(campaign_id=campaign_id, evidence_kind='hardware', expected_exchanges=count, steps=steps)
    evaluation_campaign.validate_manifest(record)
    target = output / 'manifest.json'
    target.write_text(json.dumps(record, indent=2) + '\n')
    return target


def device_config(common, device_file):
    """A copy of the common config naming the device (repo-relative file, sha256) and its endpoint: the outstation IP
    and DNP3 link address from the device file (registry.for_config checks both against it)."""
    cfg = copy.deepcopy(common)
    identity = json.loads((ROOT / device_file).read_text())['identity']
    cfg['device'] = dict(file=device_file, sha256=sha(ROOT / device_file))
    cfg['endpoints'].update(outstation_ip=identity['ip'], read_dst=identity['link_address'])
    return cfg


def native_probe(build, output, label, port, apply=False, device=None):
    """The existing native READ preflight, through the same deployed producer and offload restoration. device: a
    repo-relative device file; the probe then targets that relay (else the SEL-751 path, unchanged)."""
    build, output = Path(build).resolve(), Path(output).resolve()
    if output.exists() or not re.fullmatch(r'[A-Za-z0-9_]+', label) or not 1024 <= port <= 65535:
        raise ValueError('native preflight needs a fresh output, safe label and fixed master port')
    if apply:
        if os.environ.get('DEFENSE4_HW_AUTHORIZED') != '1':
            raise ValueError('native hardware preflight requires DEFENSE4_HW_AUTHORIZED=1')
        problems = freeze_gate.compile_problems(build, sha(build / 'response_only.p4'))
        if freeze_gate.model_summary_module().summarize_v3(build)['qualification'] != 'model_gate_passed':
            problems.append('17-driver model gate has not passed')
        if problems:
            raise ValueError('native preflight prerequisites: ' + '; '.join(problems))
        output.mkdir(parents=True)
    cfg = json.loads((HERE / 'lab.json').read_text())['common']
    if device is not None:
        cfg = device_config(cfg, device)
    engine = campaign_base.Campaign.__new__(campaign_base.Campaign)
    engine.cfg, engine.R, engine.V = cfg, cfg['hosts']['switch_remote_dir'], cfg['hosts']['vision_run_dir']
    engine.root, engine.record, engine.out = str(output), {}, print
    engine.device = campaign_base.endpoint_profiles.device_for(cfg)        # None: the SEL-751 path
    engine.rn = campaign_base.ShellRunner(cfg['hosts']) if apply else campaign_base.DryRunner()
    guard = evaluation_campaign.testbed_guard(output, {'evidence_kind':'hardware'}, {'kind':'block'}) if apply else nullcontext(None)
    with guard as ownership:
        if ownership:
            evaluation_campaign.atomic_json(ownership, dict(active=True,unsafe_restoration=False,
                campaign_dir=str(output),step_id=label,operation='native_read_preflight'))
        try:
            return _native_probe_run(engine,output,label,port,apply)
        finally:
            if ownership:
                safe = not engine.record.get('traffic_attempted')
                if not safe:
                    try:
                        flags = json.loads((output/'capture_offloads.json').read_text())
                        after = engine.step('switch','verify unchanged production after native READs',
                            'python3 '+campaign_base.q(engine.R+'/aux/observe_program.py'),check=False)
                        engine.record['production_after'] = campaign_base.runner.last_json(after.out)
                        safe = flags.get('restore_ok') is True and after.rc == 0 and engine.record['production_after'].get('program') == cfg['production']['program']
                    except (OSError,ValueError,KeyError,IndexError,TypeError):
                        safe = False
                state = dict(active=False,unsafe_restoration=not safe,campaign_dir=str(output),
                             step_id=label,operation='native_read_preflight')
                evaluation_campaign.atomic_json(ownership,state)
                (output/'native_preflight.json').write_text(json.dumps(engine.record,indent=2)+'\n')
                (output/'native_ownership.json').write_text(json.dumps(state,indent=2)+'\n')
                if not safe:
                    raise evaluation_campaign.Refused('native preflight restoration is unverified; hardware remains blocked')


def _native_probe_run(engine,output,label,port,apply):
    cfg = engine.cfg
    q = campaign_base.q
    observer = engine.R + '/aux/observe_program.py'
    engine.step('switch', 'prepare read-only program observer', 'mkdir -p ' + q(engine.R + '/aux'))
    engine.step('local', 'copy read-only program observer', 'scp -q %s %s:%s' %
                (q(HERE / 'observe_program.py'), cfg['hosts']['switch'], q(observer)))
    observed = engine.step('switch', 'verify production program before native READs', 'python3 ' + q(observer))
    if apply:
        engine.record['production_before'] = campaign_base.runner.last_json(observed.out)
        if engine.record['production_before'].get('program') != cfg['production']['program']:
            raise ValueError('native preflight requires the restored production program')
    engine.relay_vision_identity()
    command = (campaign_base.RELAY_PYTHON + ' %s/vision_run.py run %s --master-port %d --reads 2 '
               '--range 8 --gap-ms 0 --start-delay-ms 0 --read-pause-ms 25 --read-schedule mixed_full '
               '--run-sbo 0 --endpoint-profile sel751%s --apply') % (q(engine.V), label, port, engine.device_arg())
    engine.record['traffic_attempted'] = bool(apply)
    result = engine.step('vision', 'two native READs with capture; no SELECT/OPERATE', command, check=False)
    engine.step('local', 'retain native probe evidence', 'rsync -a %s:%s/ %s/' %
                (cfg['hosts']['vision'], q(engine.V + '/runs/' + label), q(output)))
    if not apply:
        return dict(status='dry-run', hardware_contact=False)
    device = {} if engine.device is None else dict(relay_ip=engine.device['identity']['ip'],
        read_schemas=campaign_base.device_read_schemas(engine.device), relay_mac=engine.device['identity']['mac'])
    report = relay_check.analyze(output, port, dict(READ=2, SELECT=0, OPERATE=0), 'mixed_full', **device)
    if result.rc:
        report['failures'].append('native master did not complete both READs')
    report['ok'] = not report['failures']
    (output / 'relay_wire.json').write_text(json.dumps(report, indent=2) + '\n')
    (output / 'native_preflight.json').write_text(json.dumps(engine.record, indent=2) + '\n')
    if not report['ok']:
        raise ValueError('native packet preflight failed: ' + '; '.join(report['failures']))
    return dict(status='native_profile_observed', observation=str(output / 'relay_wire.json'),
                hardware_contact=True, select_operate_issued=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    prep = sub.add_parser('prepare')
    prep.add_argument('build', type=Path)
    prep.add_argument('--native-observation', action='append', required=True,
                      help='relay_wire.json of the native probe; DEVICE_FILE=PATH once per device the definition names')
    prep.add_argument('--output', type=Path, required=True)
    prep.add_argument('--campaign-id', required=True)
    prep.add_argument('--definition', choices=sorted(DEFINITIONS), default='qualification')
    native = sub.add_parser('native-probe')
    native.add_argument('build', type=Path)
    native.add_argument('--output', type=Path, required=True)
    native.add_argument('--label', required=True)
    native.add_argument('--master-port', type=int, required=True)
    native.add_argument('--apply', action='store_true')
    native.add_argument('--device', help='repo-relative device file (devices/*.json); default: the SEL-751 path')
    args = parser.parse_args(argv)
    if args.command == 'native-probe':
        print(json.dumps(native_probe(args.build, args.output, args.label, args.master_port, args.apply, args.device),
                         indent=2))
        return 0
    natives = dict(item.split('=', 1) if '=' in item else (None, item) for item in args.native_observation)
    if len(natives) != len(args.native_observation):
        parser.error('one --native-observation per device')
    target = prepare(args.build, natives[None] if list(natives) == [None] else natives, args.output, args.campaign_id,
                     args.definition)
    print(target)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
