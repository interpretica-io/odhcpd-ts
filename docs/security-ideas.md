# Security test ideas

Step 3.4. Each idea → the test that implements it, or `rejected: reason`.
Sources: threats (`threat-model.md`), candidates (`findings-intake.md`),
domain pitfalls (`domain.md`), the negative side of each control.

| Idea | Source | Implemented by / disposition |
|---|---|---|
| Repeated DNR option-144 crashes/leaks | known bug | `dhcpv6-safety/dnr_flood` (exists) |
| DHCPv4 captive-portal repeated-114 alloca | known bug | `dhcpv4/t_captive_portal_prl` |
| Variant hunt: relay RA alloca over attacker PIO/RDNSS counts | variant | `router-ra/t_relay_ra_flood` |
| Spoofed-DUID RELEASE hijacks a lease (v6/v4) | threat (spoofing) | `dhcpv6-lifecycle/t_release_spoof`, `dhcpv4/t_release_spoof` |
| DECLINE pool poisoning (v6/v4) | threat (DoS) | `dhcpv6-lifecycle/t_decline_poison`, `dhcpv4/t_decline_pool_pin` |
| Unique-DUID REQUEST flood → lease amplification | threat (DoS) | `dhcpv6-lifecycle/t_request_no_solicit`, `t_many_ia`; `dhcpv4/t_discover_flood` |
| RS reflection/amplification to spoofed source | threat (DoS) | `router-ra/t_rs_flood_reflection` |
| Zero-length / overrun options in every parser | threat (malformed) | `router-ra/t_rs_zero_len_option`,`t_rs_option_overrun`; `dhcpv4/t_option_overrun`; `dhcpv6-lifecycle/t_ia_option_short` |
| DUID/FQDN length edges, no OOB | threat (malformed) | `dhcpv6-lifecycle/t_duid_bounds`,`t_fqdn_bounds`; `dhcpv4/t_duid_iaid_bounds` |
| `hlen` overread if BPF bypassed | analyzer/candidate | `dhcpv4/t_hlen_bpf_guard` (proves BPF drops it) |
| `dhcpv6_raw` emits uninitialised bytes | candidate | `config-robust/t_dhcpv6_raw_hex` |
| Hostname injection into dnsmasq hosts file | threat (injection) | `leases/t_hosts_no_injection`, `t_hostname_valid_fuzz` |
| Lease-file hostname escaping | control | `leases/t_lease_hostname_escape` |
| Truncated statefile replaces good one on ENOSPC | candidate | `leases/t_statefile_enospc_atomicity` |
| `add_lease` reachable by unprivileged local user | threat (authz) | `ubus/t_add_lease_privilege` |
| NS/DAD forging via hoplimit bypass | threat (spoofing) | `ndp/t_ns_hoplimit_code` |
| leasetime / RA numeric overflow & clamp | candidate/conformance | `config-robust/t_leasetime_overflow`,`t_ra_numeric_clamp` |
| Secrets in logs / core / temp during a crash | derived | covered by tracing (Step 9) on the safety group; `rejected as standalone` — folded into the trace checks |
| Downgrade / TLS | — | `rejected: odhcpd exposes no TLS` |
| Update-channel tampering | — | `rejected: odhcpd is not an updater` |

Every implemented idea is a `security`/`derived` row in `requirements.md` and a
test in a security or functional group. Rejections with a judgement call are
also in `decisions.md`.
