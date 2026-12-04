# odhcpd-ts: odhcpd DHCPv6/RA server security test suite

Target: odhcpd, the DHCPv6(-PD), router-advertisement, and DHCPv4 server in
Qualcomm QSDK. The suite has one dynamic group, `serve-live`. It brings the real
server up in a network namespace and drives DHCPv6 packets at it.

## Pins (QSDK `win_qsdk.common.1.0.r50` @ `16fe32f0`)

- odhcpd: `git.openwrt.org/project/odhcpd.git` @
  `b14cf98c914d8582f18c7b263814797366fa185d` (PKG_RELEASE 3, 2025-10-02), with
  10 QSDK patches in `dut/qsdk-r50/patches/`.
- Dependencies, built from QSDK-pinned commits by `scripts/build-dut.sh`:
  json-c 0.18, libubox `49056d17`, ubus `60e04048`, libnl-tiny `c0df580a`, uci
  `16ff0bad`.

## DUT build

`scripts/build-dut.sh qsdk` builds the dependency chain and odhcpd with CMake
(`-DUBUS=1 -DDHCPV4_SUPPORT=1`, OpenWrt hardening) into
`build-dut/dut-prefix/qsdk`. The binary is a PIE executable. The build is
reproducible from the pins above.

## Dynamic `serve-live` group

The group brings the real odhcpd server up and drives crafted packets at it.
Standalone bring-up needs two things, both provided in `serve-live/`:

- odhcpd blocks in `odhcpd_run()` on `while (ubus_init()) sleep(1)`. It needs a
  running `ubusd` on `/var/run/ubus/ubus.sock`. The harness starts the `ubusd`
  from the DUT dependency chain on that socket.
- odhcpd binds no DHCPv6 socket on its own. It reads the servable IPv6 prefix
  from netifd's ubus `network.interface` state, not from netlink. So the suite
  ships a small fake-netifd ubus provider (`serve-live/fake_netifd.c`, about 90
  lines against libubus and libubox). It registers `network.interface` and
  answers the `dump` method with one interface (`l3_device`, `up`, an
  `ipv6-prefix`). odhcpd's `ubus.c` parses this state.

The probe (`serve-live/run.sh`) starts `ubusd`, `fake-netifd`, and `odhcpd` in a
network namespace on a veth pair. It then drives a stdlib DHCPv6 client
(`dhcpv6-client.py`): a valid SOLICIT, a battery of malformed SOLICITs (truncated
option, bad option length, empty IA, oversized IA), then a valid SOLICIT again.

odhcpd's QSDK patches cover config-realloc handling and NDP/RA correctness, not
remote packet bugs, so the group has no crisp known-bad control. It is a liveness
and robustness test. The group reports `conformant=yes` when odhcpd binds the
DHCPv6 socket, serves an address for a valid SOLICIT, stays up across the
malformed battery, and still serves afterwards.

## Run

The suite needs the Test Environment framework as a sibling checkout:

```
git clone https://github.com/interpretica-io/test-environment ../test-environment
```

Run the suite:

```
./scripts/run.sh guess --cfg=localhost
```

The `serve-live` group needs passwordless `sudo` for `ip netns`.

## DUT build

`scripts/build-dut.sh master` builds upstream odhcpd master; `master-asan`
adds AddressSanitizer and UndefinedBehaviorSanitizer; `master-fixes` is master
with the patches in `dut/master-fixes/patches/`. The `dnr-flood/` reproducer
builds master-asan and a fixed build and shows the crash is present on one and
absent on the other.
