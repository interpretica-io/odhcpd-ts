# Step 3.2 / 3.3: findings intake (odhcpd-ts)

## Known bugs

No memory-safety defect reproduces in the inbound DHCPv6 message handler at
this pin, so the `known-bugs` group holds no reproduction. This is a recorded
result, not an omission, and no crashing input is invented.

- **The QSDK patches do not touch the inbound parse.** The ten patches carried
  on this pin (`dut/qsdk-r50/patches`) are config-reload realloc fixes
  (S-NTP, upstream option, dhcpv6_raw option, pio folder) and NDP and
  router-advertisement correctness fixes (NS loopback, SLAAC on /64, BPF
  filter, link-local). None changes `src/dhcpv6.c` inbound parse code, and none
  fixes a remote packet memory defect. The parse-safety group probes the
  inbound parse directly rather than reproducing a past defect.
- **The earlier suite had no crisp known-bad control.** The pre-skill
  odhcpd-ts suite brought the live server up in a network namespace behind a
  fake-netifd ubus provider and drove a Python DHCPv6 client at it (a valid
  SOLICIT, a battery of malformed SOLICITs, then a valid SOLICIT again). Its
  README recorded it as a liveness and robustness test with no crisp known-bad
  control, because the QSDK patches cover config-realloc and NDP/RA
  correctness, not remote packet bugs. There is no reproduced defect to carry
  over, and the netns/ubus rig is the script-driven pattern this rebuild
  removes.
- **One unconfirmed hypothesis for the fuzzer.** The client-architecture option
  handler reads a two-byte architecture code from the option data with no
  option-length check (`src/dhcpv6.c`, the `DHCPV6_OPT_CLIENT_ARCH` branch). A
  client-architecture option of length 0 or 1 at the very end of a datagram
  could read one or two bytes past the datagram on an exactly sized buffer.
  This is a hypothesis, not a confirmed defect: it has not been reproduced
  (the central native run is where the fuzzer and ASan can confirm or refute
  it), so it is recorded in `security-ideas.md` as a fuzz target and is not
  asserted as a known bug or enumerated into TRC.

If a memory-safety defect is later found in the inbound handler at this pin
(for example by the fuzz campaign, decision D7), it is triaged here, reproduced
deterministically in the `known-bugs` group with a stable verdict and a
`conf/trc.xml` `FAILED` entry, and its crashing datagram is generated at run
time and never committed (decision D5).

## Analyzer findings

INPUT NOT PROVIDED. No static-analyzer report for the pinned revision was
supplied, and this suite runs no analyzer (`inputs.md` item 8). The `analyzer`
security group therefore has no tests and states this reason in its
`package.xml`. The final report counts this as "analyzer intake: not provided",
not as "no findings". If an analyzer report arrives later, each finding is
triaged here (reachability, dynamic confirmation, verdict) and the group fills.
