# Verification (odhcpd-ts)

The final gate of the internal-create-ts standard is a dispatcher run that
matches `conf/trc.xml`. That run is serial and central (one suite at a time on
the native host) and is not performed by this rebuild. This file records what
was verified during the rebuild and what remains for the central run.

## Verified during the rebuild (local, macOS)

- **The inbound handler and its cross-unit callees were mapped at the pin.** The
  pinned odhcpd source (`b14cf98c`) was fetched and read. `handle_dhcpv6` and
  `handle_client_request` are `static`, so the harness includes the whole real
  translation unit (`#include "dhcpv6.c"`). The cross-unit callees the kept
  handler graph references were enumerated by a static scan and provided as
  stubs (`odhcpd_send`, `odhcpd_time`, `odhcpd_urandom`,
  `odhcpd_get_interface_by_index`, `odhcpd_get_interface_dns_addr`,
  `odhcpd_get_mac`, `netlink_get_interface_addrs`, `dhcpv6_ia_handle_IAs`,
  `dhcpv4_handle_msg`, `ipv6_pxe_serve_boot_url`), plus the `interfaces` global
  the linked-but-unreached relay path needs.
- **The portable harness logic compiles.** The datagram builders in
  `parse-safety/parse_drive.c` and the fuzzer wrapper logic were checked as
  plain C. The option TLV layout the builders emit matches
  `dhcpv6_for_each_option` (`_o + 4 <= end` and `olen + odata <= end`), so each
  boundary case is bounded as the test expects.
- **The XML and the conformance gate pass.** Every `package.xml` and
  `conf/trc.xml` validate with `xmllint --noout`, and
  `scripts/check-conformance.sh` exits 0 (no em-dash, no banned framing, no
  script or parsed-output pattern in the test C, the ten assessment docs
  present, both mandatory groups present, `tapi_fuzz` used).

## Pending the central native run

- **The handler translation unit compile and the dead-code-strip link.**
  `src/dhcpv6.c` is Linux-only (`sys/timerfd.h`, `resolv.h` with `_res`,
  `netinet/ether.h`), so it does not compile on the macOS workstation. The
  deployment prologue compiles it and links the consumer, and the parse-safety
  prologue builds the ASan libFuzzer target, on the native agent. A stub the
  static scan missed would surface as an undefined symbol at link; the fix is
  to stub the superset the link names (decision D10).
- **The TE build of the suite** (the `tsf-*` chain, the agent, the groups) and
  the end-to-end dispatcher run against `conf/trc.xml`.
- **The host-baseline audit iterations** report the verification host's own
  posture (decision D8); the control iterations are the guarantee and are
  expected to pass.
- **The `parse-safety/fuzz_parse` campaign** is expected to pass its progress
  check (decision D7). Whether the client-architecture option read (OQ-2) is a
  real out-of-bounds read under ASan is confirmed or refuted here.

## Expected result shape

All iterations pass, except that the host-baseline audit iterations may report
the verification host's posture as unexpected findings (decision D8). There are
no expected-`FAILED` iterations in `conf/trc.xml`: no memory-safety defect
reproduces in the inbound handler at this pin (`findings-intake.md`), so there
is no known-bug reproduction. If the fuzz campaign confirms the OQ-2 hypothesis,
a `known-bugs` reproduction and its `FAILED` TRC entry are added then.
