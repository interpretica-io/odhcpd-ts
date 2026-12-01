#!/usr/bin/env python3
# Minimal DHCPv6 client for the odhcpd dynamic suite. Sends a SOLICIT (or a
# named malformed variant) to All_DHCP_Relay_Agents_and_Servers on a link and
# reports whether the server (odhcpd) answered with an ADVERTISE, and whether
# that advertise carried an IA_NA/IA_PD address or prefix. Pure stdlib.
#
# usage: dhcpv6-client.py <iface> <template>
#   template : solicit | trunc_opt | bad_optlen | empty_ia | giant_ia
import socket, struct, sys, os

IFACE = sys.argv[1]
TEMPLATE = sys.argv[2] if len(sys.argv) > 2 else "solicit"
ALL_RELAYS = "ff02::1:2"
PORT_SRV, PORT_CLI = 547, 546

MSG_SOLICIT, MSG_ADVERTISE = 1, 2
OPT_CLIENTID, OPT_SERVERID, OPT_IA_NA, OPT_IA_PD = 1, 2, 3, 25
OPT_IAADDR, OPT_IAPREFIX, OPT_ELAPSED, OPT_ORO, OPT_RAPID = 5, 26, 8, 6, 14

def opt(code, data):
    return struct.pack("!HH", code, len(data)) + data

def parse_opts(buf):
    out = {}
    i = 0
    while i + 4 <= len(buf):
        code, olen = struct.unpack("!HH", buf[i:i+4])
        i += 4
        if i + olen > len(buf):
            break
        out.setdefault(code, []).append(buf[i:i+olen])
        i += olen
    return out

def ifindex(name):
    return socket.if_nametoindex(name)

DUID = b"\x00\x03\x00\x01\x06\x06\x06\x06\x06\x06"   # DUID-LL

def build(xid, template):
    clientid = opt(OPT_CLIENTID, DUID)
    elapsed = opt(OPT_ELAPSED, b"\x00\x00")
    oro = opt(OPT_ORO, struct.pack("!HH", 23, 24))      # DNS, domain
    ia_na = opt(OPT_IA_NA, struct.pack("!III", 0x11223344, 0, 0))
    ia_pd = opt(OPT_IA_PD, struct.pack("!III", 0x55667788, 0, 0))
    base = struct.pack("!B", MSG_SOLICIT) + xid

    if template == "solicit":
        return base + clientid + elapsed + oro + ia_na + ia_pd
    if template == "trunc_opt":                 # last option header claims body past end
        return base + clientid + elapsed + struct.pack("!HH", OPT_IA_NA, 40) + b"\x11\x22"
    if template == "bad_optlen":                # option length 0xffff
        return base + clientid + struct.pack("!HH", OPT_IA_NA, 0xffff) + b"\x00" * 4
    if template == "empty_ia":                  # IA_NA with zero-length body
        return base + clientid + elapsed + struct.pack("!HH", OPT_IA_NA, 0) + ia_pd
    if template == "giant_ia":                  # oversized but self-consistent IA_NA
        return base + clientid + elapsed + opt(OPT_IA_NA, struct.pack("!III", 1, 0, 0) + b"\x41" * 1200)
    return base + clientid + elapsed + ia_na

def main():
    idx = ifindex(IFACE)
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("::", PORT_CLI))
    s.settimeout(6)
    xid = os.urandom(3)
    pkt = build(xid, TEMPLATE)
    dst = (ALL_RELAYS, PORT_SRV, 0, idx)
    s.sendto(pkt, dst)
    print(f"client: SENT {TEMPLATE} solicit ({len(pkt)} bytes) xid={xid.hex()}", flush=True)
    got_advert = "no"; has_addr = "no"
    try:
        while True:
            data, addr = s.recvfrom(4096)
            if len(data) < 4 or data[1:4] != xid:
                continue
            if data[0] == MSG_ADVERTISE:
                got_advert = "yes"
                opts = parse_opts(data[4:])
                for code in (OPT_IA_NA, OPT_IA_PD):
                    for iabody in opts.get(code, []):
                        sub = parse_opts(iabody[12:])
                        if OPT_IAADDR in sub or OPT_IAPREFIX in sub:
                            has_addr = "yes"
                print(f"client: GOT ADVERTISE from {addr[0]} ia_opts={list(opts)}", flush=True)
                break
    except socket.timeout:
        print("client: no ADVERTISE (timeout)", flush=True)
    print(f"advert={got_advert}")
    print(f"has_addr_or_prefix={has_addr}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
