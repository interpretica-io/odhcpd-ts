# odhcpd-ts: odhcpd DHCPv6 handler security test suite

Target: the inbound DHCPv6 message handler of odhcpd, the DHCPv6(-PD),
router-advertisement and DHCPv4 server in Qualcomm QSDK. The suite isolates the
handler out of the daemon and drives crafted DHCPv6 datagrams at it in process,
under AddressSanitizer, with no network namespace, no VM and no ubus. It is
built to the internal-create-ts standard; read `docs/` first.

## Pins (QSDK `win_qsdk.common.1.0.r50` @ `16fe32f0`)

- odhcpd: `git.openwrt.org/project/odhcpd.git` @
  `b14cf98c914d8582f18c7b263814797366fa185d`, with the ten QSDK patches in
  `dut/qsdk-r50/patches/`.
- libubox: `git.openwrt.org/project/libubox.git` @ `49056d17`, used for its
  headers only (the isolated parse path uses inline list and avl macros, not a
  libubox function; decision D10).

## The DUT and how it is isolated

The untrusted-input entry is `handle_dhcpv6` in `src/dhcpv6.c` and the
server-request path it dispatches to (`handle_client_request`). It parses a
received DHCPv6 datagram: the 4-byte client header, the option walk, the
recursive relay-message unwrap (`handle_nested_message`), and the
DHCPv4-over-DHCPv6 option extraction.

The handler is `static`, so the consumer and the libFuzzer harness include the
whole real translation unit (`#include "dhcpv6.c"`), provide a fake server-mode
interface and stub definitions for the daemon callees that live in other
translation units (the lease path, the DHCPv4-over-DHCPv6 path, the PXE
boot-URL builder, the socket send, and the `odhcpd_*` and `netlink_*`
accessors), and isolate the handler with function sections and dead-code strip
(`-ffunction-sections -fdata-sections -Wl,--gc-sections`). The daemon socket
setup (`dhcpv6_init`, `dhcpv6_setup_interface`) is dropped. Under
`-fsanitize=fuzzer` a coverage allowlist
(`parse-safety/cov-allowlist.txt`) keeps the coverage PC-table from rooting the
dropped functions. See `docs/decisions.md` D10.

The lease path (`dhcpv6_ia_handle_IAs`) and true relay forwarding need the live
daemon and are out of the isolated surface (stubbed or linked-but-unreached).
The covered surface is the server-mode request parse.

## Groups

- `host-baseline` (parked, decision D9): account, filesystem-permission and
  per-process owning-user audits of the agent host, each with a known-bad
  control.
- `deployment`: fetch the pinned sources, apply the QSDK patches, compile
  `src/dhcpv6.c` with `tapi_cc`, link the consumer that drives the isolated
  handler, check the artifacts, and run one traced smoke parse of a valid
  SOLICIT.
- `parse-safety`: build the ASan libFuzzer target, run a single-process
  `tapi_fuzz` campaign over the handler, and replay ten deterministic boundary
  and negative datagrams through `parse_drive`.
- `known-bugs`: records that no memory-safety defect reproduces in the inbound
  handler at this pin (the QSDK patches do not touch the inbound parse; the
  earlier netns suite had no known-bad control).
- `analyzer`: empty; records that no analyzer report was provided.

## Build and run

The suite needs the Test Environment framework as a sibling checkout:

```
git clone https://github.com/interpretica-io/test-environment ../test-environment
```

Run the suite:

```
./scripts/run.sh guess --cfg=localhost
```

No passwordless sudo, no network namespace and no ubus are needed; the handler
is driven in process. The deployment and parse-safety groups fetch the pinned
source and build on the agent, so the agent host needs a C toolchain (clang for
the ASan libFuzzer target) and outbound git access.

## Conformance

`bash scripts/check-conformance.sh` runs the mechanical gate. The final gate is
a central native dispatcher run against `conf/trc.xml`; see `docs/verification.md`
for what was validated locally and what the central run covers.
