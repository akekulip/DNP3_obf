"""Derive the one-Tofino safety image with atomic IPv4 ID normalization.

RFC 6864 makes IPv4 ID meaningless for atomic datagrams. The protected flow
sets DF and ID zero only on unfragmented relay packets that passed the normal
parser. The unprotected arm retains the relay's IP header. The existing IPv4
checksum update covers the change.
"""

import argparse
from hashlib import sha256
from pathlib import Path

import build_safety


# The SDK's event-logged model can take more than 100 ms between an injected
# relay ACK and response. A bounded 300 ms fallback keeps valid replies from
# timing out during qualification while remaining below the bench's 2 s scan
# cadence. This value still requires the master timeout check on hardware.
HOLD_NS = 300_000_000


OLD = """        if ((bit<8>)m.dir == 1 && hdr.ip.isValid()) { hdr.ip.flags = hdr.ip.flags | 3w2; m.df_set = 1; }"""
NEW = """        if ((bit<8>)m.dir == 1 && m.enable == 1w1 && hdr.ip.isValid() && m.ip_odd == 1w0 &&
            hdr.ip.frag == 13w0 && hdr.ip.flags[0:0] == 1w0) {
            hdr.ip.flags = hdr.ip.flags | 3w2;
            hdr.ip.id = 16w0;
            m.df_set = 1;
        }"""


def derive(sealed):
    safety = build_safety.derive(sealed)
    if safety.count(OLD) != 1:
        raise ValueError("expected one atomic IPv4 normalization anchor")
    old_hold = f"32w{build_safety.HOLD_TICKS}"
    if safety.count(old_hold) != 4:
        raise ValueError("expected four held-packet deadlines")
    safety = safety.replace(old_hold, f"32w{HOLD_NS // 256}")
    return safety.replace(OLD, NEW, 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    source = derive(build_safety.SEALED.read_text(encoding="utf-8")).encode()
    with args.output.open("xb") as output:
        output.write(source)
    print(sha256(source).hexdigest())


if __name__ == "__main__":
    main()
