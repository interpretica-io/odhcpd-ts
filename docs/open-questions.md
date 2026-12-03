# Step 2.4: open questions and assumptions (odhcpd-ts)

The suite proceeds on the marked assumptions. It does not wait for an answer.

## Open questions

- **OQ-1: deployment and reachability scope.** This suite reproduces the
  handler translation unit build and drives `handle_dhcpv6` in process on a
  fake server-mode interface (decision D1, D10). It does not build the full
  daemon, run the socket layer, bring up a network namespace, or exercise ubus,
  netlink, uloop, the lease database (`dhcpv6_ia_handle_IAs`), or true relay
  forwarding. A defect that only appears in the live daemon's network handling
  or in the lease path is out of this suite's reach. The earlier netns-driven
  suite covered the live exchange; this rebuild is inbound-parse focused.
- **OQ-2: the client-architecture option read.** The `DHCPV6_OPT_CLIENT_ARCH`
  branch reads a two-byte architecture code with no option-length check. A
  length-0 or length-1 option at the datagram end may read past the buffer on
  an exactly sized allocation. This is an unconfirmed hypothesis the fuzz
  campaign targets; it is not asserted as a defect
  (`findings-intake.md`, `security-ideas.md`). Affects REQ-ROB-3, REQ-SEC-2.
- **OQ-3: fuzz-crash triage.** If the `parse-safety/fuzz_parse` campaign finds a
  crash on this pin (decision D7), telling a new class from a known one needs a
  signature allow-list the campaign checks against. That triage is deferred.
  Until it exists, `fuzz_parse` fails only on a campaign that did not run or did
  not reach the handler, and any crash is logged. Affects REQ-SEC-1.

## Assumptions

- **A1.** The pinned odhcpd at `b14cf98c` with the ten QSDK
  `win_qsdk.common.1.0.r50` patches is the revision under test. The inbound
  parse path is unchanged by the patches (decision D10, `findings-intake.md`).
- **A2.** The DHCPv6 message, option and relay grammar is as RFC 8415 defines
  it and as the odhcpd `src/dhcpv6.h` macros implement it
  (`dhcpv6_for_each_option`, the message-type and option-code constants).
- **A3.** `handle_dhcpv6` on a server-mode interface, dispatching to
  `handle_client_request`, is the parse entry under test. It is the path the
  daemon uses to parse a received client request, and its option walk and
  nested-unwrap recursion are self-contained once the lease path and the socket
  send are stubbed (decision D10).
