#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026 Interpretica Unipessoal Lda
#
# Standalone driver for the DNR alloca-in-loop reproducer. Builds odhcpd master
# with AddressSanitizer and (with the fixes applied) a second time, then drives
# the DNR flood at each and prints the verdict:
#
#   bug=present  odhcpd (master-asan) crashed with an ASan stack-overflow or
#                returned an oversized reply full of uninitialised stack.
#   bug=absent   odhcpd (master-fixes) stayed up and replied normally.
#
# Needs passwordless sudo for ip-netns and a C toolchain. Env: TS_TOPDIR.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd -P)"
export TS_TOPDIR="${TS_TOPDIR:-$(cd "${HERE}/.." && pwd -P)}"
N="${1:-700}"
CACHE="${TS_TOPDIR}/build-dut"
DEPS="${CACHE}/deps"

command -v sudo >/dev/null && sudo -n true 2>/dev/null || {
    echo "run.sh: passwordless sudo for ip-netns not available" >&2; exit 4; }

ASAN="${CACHE}/dut-prefix/master-asan/sbin/odhcpd"
[ -x "$ASAN" ] || bash "${TS_TOPDIR}/scripts/build-dut.sh" master-asan >&2 || exit 4

# fixed asan build: same flags, patches from dut/master-fixes/patches applied
FIXSRC="${CACHE}/src-master-asan"
if [ ! -x "${CACHE}/odhcpd-fixed" ]; then
    for p in "${TS_TOPDIR}"/dut/master-fixes/patches/*.patch; do
        patch -s -N -d "${FIXSRC}" -p1 < "$p" 2>/dev/null || true
    done
    FB="${CACHE}/_fixbuild"; rm -rf "$FB"
    cmake -S "${FIXSRC}" -B "$FB" -DCMAKE_BUILD_TYPE=None \
        -DCMAKE_PREFIX_PATH="${DEPS}" -DCMAKE_LIBRARY_PATH="${DEPS}/lib" \
        -DCMAKE_INCLUDE_PATH="${DEPS}/include" \
        -DCMAKE_C_FLAGS="-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fPIE -I${DEPS}/include -I${DEPS}/include/libnl-tiny" \
        -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined -pie -L${DEPS}/lib -Wl,-rpath,${DEPS}/lib" \
        -DCMAKE_POLICY_VERSION_MINIMUM=3.5 -DUBUS=1 -DDHCPV4_SUPPORT=1 >&2
    make -s -C "$FB" -j"${JOBS:-2}" >&2
    cp "$FB/odhcpd" "${CACHE}/odhcpd-fixed"
fi
FIXED="${CACHE}/odhcpd-fixed"

FAKE="${CACHE}/fake-netifd"
cc -O2 -I"${DEPS}/include" -o "$FAKE" "${TS_TOPDIR}/serve-live/fake_netifd.c" \
   -L"${DEPS}/lib" -lubus -lubox -lblobmsg_json -Wl,-rpath,"${DEPS}/lib" >&2

verdict() {  # <binary>
    timeout 90 bash "${HERE}/repro.sh" "$1" "$FAKE" "${DEPS}/lib" \
        "${HERE}/dnr-client.py" "$N" 2>/dev/null
}
echo "== master-asan (N=$N)"; OUT_BUG="$(verdict "$ASAN")"; echo "$OUT_BUG" | grep -E 'reply|alive|stack-overflow|ABORTING'
echo "== master-fixes (N=$N)"; OUT_FIX="$(verdict "$FIXED")"; echo "$OUT_FIX" | grep -E 'reply|alive'

# bug side (master-asan): crashed (alive=no) or oversized reply (leak)
bug=absent
grep -q 'odhcpd_alive=no' <<<"$OUT_BUG" && bug=present
awk -F'len=' '/^reply/ && $2+0 > 1000 {found=1} END {exit !found}' <<<"$OUT_BUG" && bug=present
# fixed side: stays up and the reply is small
fixed_ok=no
if grep -q 'odhcpd_alive=yes' <<<"$OUT_FIX" &&
   ! awk -F'len=' '/^reply/ && $2+0 > 1000 {found=1} END {exit !found}' <<<"$OUT_FIX"; then
    fixed_ok=yes
fi
echo "bug=$bug"
echo "fixed_ok=$fixed_ok"
