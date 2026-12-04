# Decisions

One entry per non-trivial choice. Context → options → choice → why →
consequences → how verified.

## D1 — Applicable standards
- **Context**: odhcpd is CPE address-configuration software (DHCPv6/DHCPv4/RA).
- **Choice**: requirements are drawn from the protocol RFCs it implements
  (RFC 8415, 9463, 9686 for DHCPv6; 2131/2132 for DHCPv4; 4861/4862, 8106 for
  RA/ND) plus ETSI EN 303 645 / EN 18031 (consumer-IoT baseline) and CIS-style
  host posture.
- **Why**: a DHCP/RA server's contract is its RFCs; the IoT baselines cover
  the CPE posture. A standard is a source of requirement rows, not a checkbox.
- **Verified**: every cited MUST for an implemented feature maps to a register
  row with the clause as its source.

## D2 — How the DUT is reached
- **Context**: tests must act as an unauthenticated LAN host against odhcpd.
- **Choice**: odhcpd runs on the **IUT agent** on an isolated veth link;
  packets are crafted engine-side and sent/received over an **RPC socket on an
  Attacker agent** on the same link (see `topology.md`). The DUT is built from
  upstream odhcpd in three variants (plain / ASan / fixes) by
  `scripts/build-dut.sh`.
- **Options**: (a) drive from the IUT's own loopback — rejected: a loopback
  "attacker" skips the real receive path and co-locates with the DUT;
  (b) a real two-machine lab — kept as the remote config, not the default.
- **Why**: the threat model's attacker is a *separate* host on the link; the
  verdict for a crash/leak must come from a packet that crossed the link.
- **Consequences**: the suite ships localhost and remote rcf configs with the
  same agent names; localhost shares the kernel/netns (noted per test).
- **Verified**: the prologue logs the topology and that each role resolves to
  a running agent.

## D3 — Build variants
- **plain**: upstream odhcpd, OpenWrt hardening flags — the shipped behaviour.
- **asan**: + AddressSanitizer/UBSan — makes memory bugs observable
  (the DNR safety group needs this to turn a silent overread into a verdict).
- **fixes**: plain + `dut/master-fixes/patches` — proves a finding is fixed;
  TRC `!odhcpd_fixes`-tagged FAILED rows flip to PASSED on this config.

## D4 — ADDR-REG coverage held back
- **Context**: an unauthenticated ADDR-REG (RFC 9686) spoofing finding is not
  yet reported upstream; its reproducer was removed before the suite went
  public.
- **Choice**: the public suite keeps **conformance** coverage of ADDR-REG
  (the interface exists and must be tested) but not the exploit reproducer,
  until the finding is disclosed. The reproducer returns under embargo.
- **Verified**: breadcrumb scan shows no `reg_spoof`/ADDR-REG exploit in the
  public history; a conformance test (valid registration behaviour) may stay.

## D5 — Protocol crafting: engine-side builders + RPC send
- **Context**: tests need to send arbitrary DHCPv6/DHCPv4/ICMPv6 packets.
- **Choice**: packets are built by pure engine-side C helpers in `lib/`
  (`tsapi_dhcpv6`, and new `tsapi_dhcpv4`, `tsapi_ra`) and sent/received via
  `tapi_rpc` sockets on the Attacker agent. No `scapy`, no shell, no packet
  tool scraped — the hard rule. Raw ICMPv6 / broadcast UDP use the agent's
  real sockets over RPC.
- **Why**: a structured builder + a typed RPC result, not parsed tool output.

## D6 — tsapi_chmod runs chmod(1) (no chmod RPC in TE)
- **Context**: `tsapi_install()` and `tsapi_mkdir()` must set a file/dir mode
  on the agent (e.g. the odhcpd binary must be executable). The TE build in
  use exposes no `chmod`/`fchmod` RPC (`rpc_chmod` does not exist).
- **Options**: (a) `rpc_chmod` — rejected: not in this TE; (b) set the mode at
  create time — rejected: `tapi_file_copy_ta` does not take a mode; (c) run
  `/bin/chmod` with an argv array over `tapi_devtool_run`.
- **Choice**: (c). `tsapi_chmod()` runs `/bin/chmod <octal> <path>` with an
  argv array, no shell.
- **Why this does not break the "APIs, not programs" rule**: it is a
  provisioning helper that installs the DUT, not test logic, and the rule's
  provisioning carve-out covers it. No test calls `tsapi_chmod` directly.
- **Verified**: the suite builds and the installed odhcpd is executable and
  starts (the serve / lifecycle groups start it).
