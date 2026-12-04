# odhcpd — domain assessment

Step 2.1 of the suite build. What odhcpd is, where it runs, who touches it,
and what breaks when it fails. Drives the requirements register
(`requirements.md`) and the threat model (`threat-model.md`).

## Product class and operating environment

odhcpd is the OpenWrt DHCPv6 / Router-Advertisement / DHCPv4 server, as
shipped on consumer and small-business CPE/routers (and, for this suite, the
Qualcomm QSDK build). It is a long-running daemon started by procd, **runs as
root**, and is the address-configuration authority for every host on the LAN
it serves. When it fails:

- a crash takes down DHCPv6, RA **and** DHCPv4 at once (one process) — every
  client on the link loses or cannot renew addressing: a link-wide outage;
- a memory-disclosure bug leaks other clients' data (DUIDs, hostnames, keys)
  from a root process;
- a bad lease/RA can misconfigure or blackhole a whole segment.

Product class → requirement sources (recorded in `decisions.md`): **Consumer
IoT / CPE** (ETSI EN 303 645, EN 18031) and **any network service** (the
DHCPv6/DHCPv4/ND RFCs it implements, CIS-style host posture). The RFC MUSTs
for the features it implements are requirements even where no product doc
repeats them.

## Actors and roles

| Actor | Trust | Reaches |
|---|---|---|
| LAN client (unauthenticated) | untrusted | DHCPv6 (ff02::1:2 / unicast), DHCPv4 broadcast/unicast, ICMPv6 RS/ND on the link |
| Relay agent | semi-trusted | DHCPv6 RELAY-FORW, DHCPv4 giaddr/option-82 |
| Local user on the router | partly trusted | ubus interface, the lease/state files it reads |
| Administrator | trusted | UCI config, reload (SIGHUP) |
| dnsmasq (same host) | trusted consumer | reads the hostfile odhcpd writes from client-supplied names |
| Attacker positions | untrusted | LAN neighbour (adjacent), local unprivileged user |

The primary attacker is an **unauthenticated host on a served link**: no
credentials, root-privileged target, link-local reach. This is exactly the
`AV:A/PR:N` position of the DNR finding and is the suite's main attacker role
(an Attacker agent distinct from the IUT — see `topology.md`).

## Interfaces (entry points)

Each gets a requirement owner spec in the register.

- **DHCPv6 server** (UDP 547, ff02::1:2 and unicast) — SOLICIT, REQUEST,
  RENEW, REBIND, RELEASE, DECLINE, CONFIRM, INFORMATION-REQUEST, RELAY-FORW;
  IA_NA and IA_PD (prefix delegation); options incl. ORO, DNR (144), SNTP/NTP,
  captive-portal, FQDN. Spec: RFC 8415, 9463 (DNR), plus odhcpd config.
- **DHCPv6 address registration** (RFC 9686, ADDR-REG-INFORM/REPLY) — a
  separate finding already held back; the interface still needs conformance
  coverage.
- **DHCPv4 server** (UDP 67) — DISCOVER/OFFER/REQUEST/ACK/NAK/DECLINE/INFORM/
  RELEASE, FORCERENEW, LEASEQUERY family; options incl. PRL (55), option 82,
  requested-IP, hostname. Spec: RFC 2131/2132.
- **Router Advertisement / NDP** (ICMPv6 on the link) — RA with PIO, RDNSS,
  DNSSL, route info, DNR-in-RA, MTU; answers Router Solicitations; NDP proxy.
  Spec: RFC 4861/4862, 8106, 9463.
- **ubus** (local IPC) — management/state objects and methods.
- **UCI config** (files, SIGHUP reload) — the admin interface.
- **Lease / state files + hostfile** (filesystem) — written from
  client-supplied names, read by dnsmasq and on restart.

"No spec" interfaces (ubus object shapes, the statefile format) are noted in
the register as internal-doc owned.

## Data

- **Secret / integrity-critical**: the DHCPv6 reconfigure key (the DNR leak
  exposed it), lease bindings (DUID ↔ address), the authority to answer for
  the link.
- **Personal / tracking**: client hostnames, DUIDs, MAC/chaddr, the lease
  table (who is on the network).
- **Client-sourced text that reaches a file dnsmasq parses**: hostnames and
  FQDNs — an injection surface into a second program.

## Lifecycle

install (QSDK/OpenWrt package) → procd start as root → read UCI config →
serve on each configured interface → reload on SIGHUP / config change →
persist leases across restart. Each phase has requirements: a malformed
config must not crash the daemon or silently drop a security option; a
restart must not lose or corrupt bindings; a reload must apply or cleanly
reject new config.

## Domain pitfalls (feed the threat model and derived requirements)

- Link-reachable, unauthenticated, root target — the classic CPE exposure;
  anything reachable from the LAN that crashes or leaks is high impact.
- Hand-rolled packet parsers over attacker-controlled option/length/count
  fields (the DNR `alloca`-in-a-loop bug is one instance of this class —
  look for siblings in every option loop across DHCPv6, DHCPv4 and RA).
- Stateful bindings keyed by client-supplied DUID/client-id — spoofing and
  cross-client release/renew.
- Client text written into files another daemon parses — injection.
- One process for three protocols — a single crash is a triple outage.
- `AV:A` mitigations (VLAN/RA-Guard/DHCP-Guard) live outside odhcpd, so the
  daemon must itself be robust, not assume a clean link.
