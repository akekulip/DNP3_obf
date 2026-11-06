#!/usr/bin/env python3
"""Dr. Lin's split questions from captured pcaps (docs/B13_PLAN.md, "Split questions for Monday").

  $RESEARCH_PYTHON scripts/analysis/split_answers.py PCAP [PCAP ...] [--outstation-ip IP] [--port 20000] --output OUT.json

Input: real captures only (several files from one host are merged by timestamp, e.g. a trial's out.pcap and in.pcap).
Per TCP connection to the outstation port, an exchange starts at each master data segment and holds every outstation
data segment until the next master data segment. Per exchange:
- the request's DNP3 function code (1 READ, 0 CONFIRM, ...);
- pieces: the outstation's data segments (pcap file and 1-based packet number, kernel time, TCP seq, length);
- frames: the DNP3 link frames of the response bytes in sequence order, with transport FIR/FIN and, on a FIR frame,
  the application control (FIR/FIN/CON) and function code;
- acks_between: the master's segments acknowledging response bytes between the first and last piece;
- gaps_ms between consecutive pieces;
- CLRT as relay_check measures it (scripts/checks/relay_check.py:585-586): from the outstation's first segment that
  acknowledges the request to the first piece (clrt_first_ms) and to the last piece (clrt_last_ms, the CLRT);
  piggyback when that first acknowledging segment is itself a data piece.
"""
import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import statistics
import sys

sys.path[:0] = [str(Path(__file__).resolve().parents[1] / 'checks'), str(Path(__file__).resolve().parents[1] / 'model')]
import wire_check as wc  # noqa: E402
from dnp3_std import frame_length  # noqa: E402

ACK = 0x10


def frames_of(stream):
    """Link frames of a DNP3 byte stream: sizes and per-frame transport/application fields; leftover octets."""
    sizes, details, i = [], [], 0
    while i + 10 <= len(stream) and stream[i:i + 2] == b'\x05\x64':
        user = stream[i + 2] - 5
        size = frame_length(user)
        data = b''.join(stream[i + 10 + 18 * k:i + 10 + 18 * k + 16] for k in range(math.ceil(user / 16)))[:user]
        detail = dict(octets=size, user=user)
        if data:
            th = data[0]
            detail.update(fir=bool(th & 0x40), fin=bool(th & 0x80), transport_seq=th & 0x3f)
            if th & 0x40 and len(data) >= 3:
                ac = data[1]
                detail.update(app_fir=bool(ac & 0x80), app_fin=bool(ac & 0x40), app_con=bool(ac & 0x20),
                              app_seq=ac & 0x0f, function=data[2])
                if len(data) >= 5 and data[2] in (0x81, 0x82):
                    detail['iin'] = data[3:5].hex()
        sizes.append(size)
        details.append(detail)
        i += size
    return sizes, details, len(stream) - i


def request_function(payload):
    _, details, _ = frames_of(payload)
    return details[0].get('function') if details else None


def analyze(pcaps, outstation_ip=None, port=20000):
    segs, inputs = [], {}
    for path in pcaps:
        path = Path(path)
        inputs[str(path)] = hashlib.sha256(path.read_bytes()).hexdigest()
        for s in wc.parse(path)[0]:
            s['pcap'], s['packet'] = str(path), s['index'] + 1
            segs.append(s)
    segs.sort(key=lambda s: (s['timestamp_ns'], s['pcap'], s['index']))
    is_out = lambda s: s['sport'] == port and (outstation_ip is None or s['src'] == outstation_ip)      # noqa: E731
    is_master = lambda s: s['dport'] == port and (outstation_ip is None or s['dst'] == outstation_ip)  # noqa: E731
    exchanges, open_by_flow = [], {}
    for s in segs:
        if not (is_out(s) or is_master(s)):
            continue
        flow = s['dport'] if is_out(s) else s['sport']
        if is_master(s) and s['len']:
            ex = dict(master_port=flow, request=dict(pcap=s['pcap'], packet=s['packet'], t_ns=s['timestamp_ns'],
                                                     seq=s['seq'], len=s['len']),
                      request_end=(s['seq'] + s['len']) % 2 ** 32, request_function=request_function(s['payload']),
                      first_ack=None, pieces=[], acks_between=[], payload=b'')
            exchanges.append(ex)
            open_by_flow[flow] = ex
            continue
        ex = open_by_flow.get(flow)
        if ex is None:
            continue
        if is_out(s):
            if ex['first_ack'] is None and s['flags'] & ACK and s['ack'] == ex['request_end']:
                ex['first_ack'] = dict(packet=s['packet'], t_ns=s['timestamp_ns'], data=bool(s['len']))
            if s['len']:
                ex['pieces'].append(dict(pcap=s['pcap'], packet=s['packet'], t_ns=s['timestamp_ns'], seq=s['seq'],
                                         len=s['len'], ack=s['ack']))
                ex['payload'] += s['payload']
        elif ex['pieces'] and s['flags'] & ACK and not s['len']:
            ex['acks_between'].append(dict(pcap=s['pcap'], packet=s['packet'], t_ns=s['timestamp_ns'], ack=s['ack']))
    out = []
    for ex in exchanges:
        if not ex['pieces']:
            continue
        pieces, payload = ex['pieces'], ex.pop('payload')
        last_t = pieces[-1]['t_ns']
        ex['acks_between'] = [a for a in ex['acks_between'] if a['t_ns'] <= last_t]
        sizes, details, leftover = frames_of(payload)
        first_ack = ex['first_ack']
        ex.update(octets=len(payload), frames=sizes, frame_details=details, leftover=leftover,
                  gaps_ms=[(b['t_ns'] - a['t_ns']) / 1e6 for a, b in zip(pieces, pieces[1:])],
                  piggyback=bool(first_ack and first_ack['data']),
                  clrt_first_ms=(pieces[0]['t_ns'] - first_ack['t_ns']) / 1e6 if first_ack else None,
                  clrt_last_ms=(last_t - first_ack['t_ns']) / 1e6 if first_ack else None)
        out.append(ex)
    groups = Counter((e['request_function'], e['octets'], len(e['pieces']), tuple(e['frames'])) for e in out)
    summary = []
    for (function, octets, n_pieces, frames), n in sorted(groups.items(), key=lambda kv: (str(kv[0][0]), kv[0][1:])):
        mine = [e for e in out if (e['request_function'], e['octets'], len(e['pieces']), tuple(e['frames'])) ==
                (function, octets, n_pieces, frames)]
        gaps = [g for e in mine for g in e['gaps_ms']]
        clrt = [e['clrt_last_ms'] for e in mine if e['clrt_last_ms'] is not None and not e['piggyback']]
        summary.append(dict(request_function=function, octets=octets, pieces=n_pieces, frames=list(frames), n=n,
                            gap_ms=dict(min=min(gaps), median=statistics.median(gaps), max=max(gaps)) if gaps else None,
                            clrt_last_ms_median=statistics.median(clrt) if clrt else None,
                            piggyback=sum(e['piggyback'] for e in mine)))
    return dict(schema='split-answers-v1', inputs=inputs, outstation_ip=outstation_ip, port=port,
                exchanges=out, summary=summary)


def trials(directories, port=20000):
    """--trials: every campaign trial directory (its out.pcap + in.pcap), summaries only, plus the totals."""
    rows, totals = [], Counter()
    for directory in directories:
        report = analyze([Path(directory) / 'out.pcap', Path(directory) / 'in.pcap'], None, port)
        relays = sorted({s['src'] for path in (Path(directory) / 'in.pcap',) for s in wc.parse(path)[0]
                         if s['sport'] == port})
        rows.append(dict(trial=str(directory), outstation=relays, inputs=report['inputs'], summary=report['summary']))
        for s in report['summary']:
            totals[(','.join(relays), s['request_function'], s['octets'], s['pieces'], tuple(s['frames']))] += s['n']
    return dict(schema='split-answers-trials-v1', port=port, trials=rows,
                totals=[dict(outstation=k[0], request_function=k[1], octets=k[2], pieces=k[3], frames=list(k[4]), n=n)
                        for k, n in sorted(totals.items(), key=lambda kv: (kv[0][0], str(kv[0][1]), kv[0][2:]))])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('pcaps', nargs='+', type=Path, help='pcap files, or trial directories with --trials')
    parser.add_argument('--trials', action='store_true')
    parser.add_argument('--outstation-ip')
    parser.add_argument('--port', type=int, default=20000)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args(argv)
    if args.trials:
        report = trials(args.pcaps, args.port)
        report['tool_sha256'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
        args.output.write_text(json.dumps(report, indent=1) + '\n')
        for t in report['totals']:
            print('%-13s fc %-4s %4d octets  pieces %d  frames %-12s n %d' % (
                t['outstation'], t['request_function'], t['octets'], t['pieces'], t['frames'], t['n']))
        return 0
    report = analyze(args.pcaps, args.outstation_ip, args.port)
    report['tool_sha256'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    args.output.write_text(json.dumps(report, indent=1) + '\n')
    for s in report['summary']:
        print('fc %-4s %4d octets  pieces %d  frames %-12s n %4d  gap %s  CLRT(last) median %s  piggyback %d' % (
            s['request_function'], s['octets'], s['pieces'], s['frames'], s['n'],
            s['gap_ms'] and '%.3f/%.3f/%.3f ms' % (s['gap_ms']['min'], s['gap_ms']['median'], s['gap_ms']['max']),
            s['clrt_last_ms_median'] and '%.3f ms' % s['clrt_last_ms_median'], s['piggyback']))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
