#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Interpretica Unipessoal Lda
#
# odhcpd dynamic serve-live probe. Brings the real odhcpd server up in a network
# namespace with ubusd and a minimal fake-netifd ubus provider (odhcpd sources
# its servable IPv6 prefix from netifd's ubus state, not netlink), then drives a
# DHCPv6 client at it (harness.sh + dhcpv6-client.py) with a valid SOLICIT, a
# battery of malformed SOLICITs, and a valid SOLICIT again.
#
# odhcpd's QSDK patches are config-realloc / NDP-correctness, not remote
# packet-parse CVEs, so there is no crisp remote known-bad control; this is a
# liveness + robustness suite. conformant=yes iff odhcpd binds the DHCPv6
# socket, serves an address for a valid SOLICIT, stays up across the malformed
# battery, and still serves a valid SOLICIT afterwards.
#
# Needs passwordless sudo for `ip netns`. Env: TS_TOPDIR (suite root).
set -uo pipefail
export HOME="${HOME:-$(getent passwd "$(id -un)" 2>/dev/null | cut -d: -f6)}"
HERE="$(cd "$(dirname "$0")" && pwd -P)"
export TS_TOPDIR="${TS_TOPDIR:-$(cd "${HERE}/.." && pwd -P)}"
CLIENT="${HERE}/dhcpv6-client.py"
HARNESS="${HERE}/harness.sh"

command -v sudo >/dev/null && sudo -n true 2>/dev/null || {
    echo "run.sh: passwordless sudo for ip-netns not available" >&2; exit 4; }

# Build the DUT + its dep chain (cached), then compile the fake-netifd provider.
ODHCPD="${TS_TOPDIR}/build-dut/dut-prefix/qsdk/sbin/odhcpd"
DEPS="${TS_TOPDIR}/build-dut/deps"
[ -x "$ODHCPD" ] || bash "${TS_TOPDIR}/scripts/build-dut.sh" qsdk >&2 || { echo "run.sh: odhcpd build failed" >&2; exit 4; }
[ -d "$DEPS/include" ] || { echo "run.sh: dep chain missing at $DEPS" >&2; exit 4; }

FAKE="${TS_TOPDIR}/build-dut/fake-netifd"
cc -O2 -I"${DEPS}/include" -o "$FAKE" "${HERE}/fake_netifd.c" \
   -L"${DEPS}/lib" -lubus -lubox -lblobmsg_json -Wl,-rpath,"${DEPS}/lib" \
   >&2 || { echo "run.sh: fake-netifd compile failed" >&2; exit 4; }

OUT=$(timeout 120 bash "$HARNESS" "$ODHCPD" "$FAKE" "${DEPS}/lib" "$CLIENT" 2>/dev/null)
get() { echo "$OUT" | grep -E "^$1=" | cut -d= -f2; }

ss=$(get served_setup); fs=$(get first_served)
sb=$(get survived_battery); fin=$(get final_served)
echo "served_setup=${ss:-err}"
echo "first_served=${fs:-err}"
echo "survived_battery=${sb:-err}"
echo "final_served=${fin:-err}"

conformant=yes
[ "${ss:-0}" -ge 1 ] 2>/dev/null || conformant=no   # odhcpd bound the DHCPv6 socket
[ "$fs"  = yes ] || conformant=no                    # served an address for a valid SOLICIT
[ "$sb"  = yes ] || conformant=no                    # stayed up across the malformed battery
[ "$fin" = yes ] || conformant=no                    # still serves afterwards
echo "conformant=$conformant"
