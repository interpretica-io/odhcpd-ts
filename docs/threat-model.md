# Threat model

Step 3.1. Inputs: `domain.md`, `requirements.md`, the known bugs and the
module analysis. Attacker positions are agent roles (`topology.md`): a
LAN-adjacent unauthenticated host (primary) and a local unprivileged user.

## Assets

| Asset | Why it matters |
|---|---|
| Availability of odhcpd | one process serves DHCPv6+RA+DHCPv4; a crash is a link-wide addressing outage |
| DHCPv6 reconfigure key | forges authenticated Reconfigure; the DNR overread leaked it |
| Lease bindings (DUID/chaddr ↔ address) | integrity of who holds which address; spoofed release/decline denies service |
| Client PII (hostnames, DUIDs, MACs) | tracking; leaked from a root process |
| The hosts file dnsmasq parses | client-named records feed DNS; injection → DNS spoofing |
| The host (router) itself | odhcpd runs as root; memory-safety bugs are root-level |

## Trust boundaries and entry points

| Entry point | Reachable by | Pre-auth | Agent role |
|---|---|---|---|
| DHCPv6 (UDP 547, ff02::1:2 / unicast / RELAY-FORW) | LAN host, relay | yes | Attacker |
| DHCPv4 (UDP 67, broadcast / unicast) | LAN host | yes | Attacker |
| ICMPv6 RS / NDP on the link | LAN host | yes | Attacker |
| ubus object `dhcp` (`add_lease` mutates) | local process | ubusd/rpcd ACL only | Local-user |
| UCI config + SIGHUP reload | admin | n/a (trusted) | IUT (fault cases) |
| lease/hosts/state files | written root; hosts read by dnsmasq | client text inside | IUT + Attacker-as-content |

## Threats per entry point (STRIDE → CWE → test)

**DHCPv6 / DHCPv4 packet parsers** (unauth, root):
- **DoS** (CWE-770/674/789): repeated DNR option-144 `alloca` growth (known, fixed by 0002/0001); REQUEST/SOLICIT flood with unique DUIDs allocates unbounded leases (REQ-V6-03/12); DECLINE pool poison (REQ-V6-06, REQ-V4-09); RS reflection to spoofed source (REQ-RA-07). → `dhcpv6-lifecycle`, `dhcpv4`, `router-ra`.
- **Information disclosure** (CWE-908/125): DNR stack overread leaked the reconfigure key (known, 0001); `dhcpv6_raw` emits uninitialised bytes on malformed hex (REQ-CFG-02); `hlen` overread of `chaddr` if the BPF is bypassed (REQ-V4-04). → safety + config-robust groups, ASan.
- **Spoofing / Tampering** (CWE-290/345): RELEASE/DECLINE/RENEW keyed on spoofable DUID/chaddr with no source binding (REQ-V6-05, REQ-V4-08); PD subnet-id hint steers placement (REQ-PD-02); ADDR-REG source-spoof (embargoed). → state-abuse tests.
- **Malformed input** (CWE-20/787/125): zero-length/overrun options across all three parsers (REQ-RA-04/05, REQ-V4-05, REQ-V6-09); DUID/FQDN length edges (REQ-V6-10/11). The hand-rolled option walkers bound the buffer but not per-option minimums — every reader must length-check; the tests drive each reader at its edge.

**ICMPv6 RS/NDP**:
- **Spoofing** (CWE-290): NS/DAD forging mitigated only by the self-enforced hoplimit==255 check (REQ-ND-02) — if skipped, off-link forgers get in. → `ndp`.
- **DoS/Reflection** (CWE-406): solicited RA sent to the RS source address (REQ-RA-07). → `router-ra`.

**ubus `add_lease`** (local):
- **Elevation / improper authorization** (CWE-862): odhcpd does no caller check; only the ubusd/rpcd ACL gates a state-changing method (REQ-UBUS-04). The suite proves the ACL denies an unprivileged local user. → `ubus`, Local-user agent.
- **Malformed input** (CWE-20): attacker-controlled blob into the config parser (REQ-UBUS-03). → `ubus`.

**Config / reload** (fault model, trusted author but robustness matters):
- **DoS/incorrect calc** (CWE-190): leasetime multiply overflow (REQ-CFG-01); RA numerics out of range (REQ-CFG-05). → `config-robust`.
- **Reliability** (CWE-755): a bad section must not crash the daemon or leak across reloads (REQ-CFG-07).

**Hosts file → dnsmasq** (client text crosses a program boundary):
- **Injection** (CWE-74/150): the hosts writer does no escaping and trusts the `hostname_valid` gate; `odhcpd_hostname_valid` caps per-label but not total length (REQ-STATE-02/03). → `leases`.
- **Data integrity under fault** (CWE-459): ENOSPC can replace a good lease/hosts file with a truncated one (REQ-STATE-04). → `leases`, fault injection.

## Existing controls (each is a security requirement and a test target)

- BPF prefilter on the DHCPv4 socket (op/htype/hlen/cookie) — REQ-V4-04 proves it drops a bad `hlen` so the unchecked `odhcpd_print_mac` is never reached over the wire.
- Bounded option walkers (dhcpv6.h:171, dhcpv4.h:193) — the malformed tests prove they bound.
- `statefiles_escape_hostname` for the lease file — REQ-STATE-01 proves it escapes.
- `hostname_valid` gate for the hosts file — REQ-STATE-02/03 probe its completeness.
- RELAY-FORW hop-count limit 32 — REQ-V6-15.
- ubusd/rpcd ACL in front of `add_lease` — REQ-UBUS-04.

## Rating

Highest impact × likelihood (deepest tests, ASan, tracing): the unauth packet
parsers (DoS + disclosure) and the hosts-file injection path. Medium: spoofed
state abuse and config robustness. The rating sets test depth, not whether a
threat is tested — every row above has a test or an exclusion.
