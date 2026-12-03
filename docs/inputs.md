# Step 1: inputs (odhcpd-ts)

This suite is generated from the inputs below. The report records which inputs
were present.

1. **Suite name.** `odhcpd-ts`. Environment suffix `TE_TS_ODHCPD`.
2. **Maintainer.** Aleksandr Terentev <aleksandr.terentev@interpretica.io>.
3. **Target configuration.** `localhost`. One IUT Test Agent runs on the engine
   host. No hardware, no network namespace, no VM. See `topology.md`.
4. **The DUT and how a caller reaches it.** The DUT is the inbound DHCPv6
   message handler of odhcpd as Qualcomm QSDK ships it. odhcpd is the
   DHCPv6(-PD), router-advertisement and DHCPv4 server on QSDK's OpenWrt-based
   devices. The untrusted-input entry under test is the central datagram
   handler `handle_dhcpv6` in `src/dhcpv6.c` and the server request path it
   dispatches to (`handle_client_request`), which parses a received DHCPv6
   datagram: the 4-byte client header, the option walk
   (`dhcpv6_for_each_option`), the recursive relay-message unwrap
   (`handle_nested_message`), and the DHCPv4-over-DHCPv6 option extraction. A
   remote peer (a LAN client or a relay) controls the bytes. The pin is odhcpd
   at `git.openwrt.org/project/odhcpd.git` commit
   `b14cf98c914d8582f18c7b263814797366fa185d` with the ten QSDK
   `win_qsdk.common.1.0.r50` patches (manifest @ `16fe32f0`) under
   `dut/qsdk-r50/patches`. libubox is pinned at `49056d17` for its headers only
   (decision D10).
5. **Security requirements.** The user stated none. This suite derives them from
   the threat model (`threat-model.md`). The agent (lasirena) is lab-crashable.
   This handler DUT runs in user space and needs no kernel probe.
6. **Deployment.** odhcpd ships as source. A Yocto / OpenWrt recipe compiles it
   and installs the daemon. There is no standalone handler install. The
   `deployment` group reproduces the handler build: it fetches the pinned
   source, applies the QSDK patches, compiles the handler translation unit
   (`src/dhcpv6.c`), and links the parse entry into a minimal consumer. It then
   checks the produced artifacts. See `decisions.md`, decision D1.
7. **Known bugs.** None reproduces in the inbound handler at this pin. The ten
   QSDK patches are config-reload realloc fixes and NDP/router-advertisement
   correctness fixes; none touches the inbound message parse and none fixes a
   remote packet memory defect. The earlier odhcpd-ts suite drove the live
   server over a network namespace and recorded no crisp known-bad control (its
   README called it a liveness and robustness test). `findings-intake.md`
   records this with the reason. No crashing input is invented.
8. **Analyzer report.** INPUT NOT PROVIDED. No static-analyzer report for the
   pinned revision was supplied. This suite runs no analyzer. The `analyzer`
   security group stays empty and states the reason. It is not silently absent.
   See `findings-intake.md`, the analyzer section.
9. **Specifications.** The interface is the DHCPv6 message format (RFC 8415,
   the message header, the option TLV grammar, and the relay-forward
   encapsulation) and the odhcpd internal reply build. The wire grammar and the
   input-resilience clauses are the owner specifications for this handler.
