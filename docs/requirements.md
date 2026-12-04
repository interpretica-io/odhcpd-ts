# Requirements register

Step 2.2. One row per requirement: ID, Source, Text, Class, Priority,
Verification (test/iteration, or `excluded: reason`). Classes: functional,
boundary, state-abuse, malformed, DoS, security, privacy, robustness,
conformance, observability. Sources: RFC clause / known bug / analyzer /
derived / assumption / standard.

`file:line` anchors are into `/Users/mmenshikov/src/advent_of_bugs/odhcpd/src`.

Verification names a planned group/test; the suite is built to satisfy these
rows (Step 6/8), and `traceability.md` tracks which are implemented.

## DHCPv6 lifecycle (REQ-V6-*) — dhcpv6.c, dhcpv6-ia.c

| ID | Source | Text | Class | Prio | Verification |
|---|---|---|---|---|---|
| REQ-V6-01 | RFC 8415 | SOLICIT (CLIENTID+IA_NA) → ADVERTISE with ServerID and an IA_ADDR; the unbound lease auto-expires ~60s and is never committed without rapid-commit (dhcpv6-ia.c:1602) | functional | H | dhcpv6-lifecycle/t_solicit_advertise |
| REQ-V6-02 | RFC 8415 | SOLICIT+RAPID_COMMIT → REPLY with rapid-commit echoed and a bound lease (dhcpv6.c:846) | functional/state | H | dhcpv6-lifecycle/t_rapid_commit |
| REQ-V6-03 | derived | a bare REQUEST with a fresh DUID+IAID (no prior SOLICIT) binds a lease (dhcpv6-ia.c:1487); a flood of unique DUIDs must not crash or grow leases unbounded | state-abuse/DoS | H | dhcpv6-lifecycle/t_request_no_solicit |
| REQ-V6-04 | RFC 8415 | RENEW for an unknown DUID+IAID → NoBinding(3), no lease allocated (dhcpv6-ia.c:1643) | state-abuse | M | dhcpv6-lifecycle/t_renew_unknown |
| REQ-V6-05 | derived/security | RELEASE matches on DUID+IAID only with no source binding (dhcpv6-ia.c:1414,1656): a spoofed-DUID RELEASE can tear down another client's lease — asserted and recorded as a finding | state-abuse/security | H | dhcpv6-lifecycle/t_release_spoof |
| REQ-V6-06 | derived | DECLINE blocks a dynamic host-id ~3600s and zeroes the DUID (dhcpv6-ia.c:1672); repeated DECLINE must degrade gracefully, server up | DoS | M | dhcpv6-lifecycle/t_decline_poison |
| REQ-V6-07 | RFC 8415 | CONFIRM for an off-link address → NotOnLink(4), no assignment (dhcpv6-ia.c:1684) | functional | M | dhcpv6-lifecycle/t_confirm_offlink |
| REQ-V6-08 | derived | CONFIRM with two IA_NA sharing an IAID → UnspecFail(1) (dhcpv6-ia.c:1306) | malformed | M | dhcpv6-lifecycle/t_confirm_dup_iaid |
| REQ-V6-09 | derived | an IA_NA option with olen=11 or 0 is skipped, no OOB on iaid/t1/t2 (dhcpv6-ia.c:1325) | boundary | H | dhcpv6-lifecycle/t_ia_option_short |
| REQ-V6-10 | derived | DUID length 9/131/0 ignored, 10/130 accepted; fixed `clientid.buf[130]` never overrun (dhcpv6.c:763, dhcpv6-ia.c:1302) | boundary | H | dhcpv6-lifecycle/t_duid_bounds |
| REQ-V6-11 | derived | FQDN olen 1/256/malformed handled with no OOB on `fqdn_buf[256]` (dhcpv6-ia.c:1217); only valid labels parsed | boundary/malformed | H | dhcpv6-lifecycle/t_fqdn_bounds |
| REQ-V6-12 | derived | a single packet packing tens of distinct-IAID IA_NA options yields a bounded reply (build_ia stops, dhcpv6-ia.c:794) but allocates a lease per IAID (dhcpv6-ia.c:1499); a flood must not crash the server | DoS/boundary | H | dhcpv6-lifecycle/t_many_ia |
| REQ-V6-13 | RFC 8415 | a message unicast where multicast is required gets UseMulticast and no other options (dhcpv6.c:754) | conformance | M | dhcpv6-lifecycle/t_unicast_usemulticast |
| REQ-V6-14 | derived | a client spoofing the server DUID as its CLIENTID is dropped (dhcpv6.c:827); recorded as a self-talk conformance quirk | conformance | L | dhcpv6-lifecycle/t_clientid_is_serverid |
| REQ-V6-15 | RFC 8415 | nested RELAY-FORW is processed up to HOP_COUNT_LIMIT=32 and dropped deeper, no stack growth (dhcpv6.c:251) | boundary/DoS | M | dhcpv6-lifecycle/t_relay_forw_depth |

## IA_PD prefix delegation (REQ-PD-*) — dhcpv6-ia.c

| ID | Source | Text | Class | Prio | Verification |
|---|---|---|---|---|---|
| REQ-PD-01 | RFC 8415 | IA_PD hint prefix_len 1/33/64/65 is clamped ≤64 and to `dhcpv6_pd_min_len`, no shift UB (dhcpv6-ia.c:1352,363) | boundary | H | dhcpv6-pd/t_pd_hint_sizing |
| REQ-PD-02 | derived | the client-supplied subnet-id hint steers slot placement only when the slot is free (dhcpv6-ia.c:1515,365) | functional/security | M | dhcpv6-pd/t_pd_hint_slot |
| REQ-PD-03 | RFC 8415 | full PD lifecycle SOLICIT→REQUEST→RENEW→REBIND→RELEASE applies and withdraws the route, NoBinding after release (dhcpv6-ia.c:1623) | functional/state | H | dhcpv6-pd/t_pd_lifecycle |
| REQ-PD-04 | derived | REBIND with no binding is not answered with authority it lacks (dhcpv6.c:885) | conformance | M | dhcpv6-pd/t_rebind_no_binding |

## DHCPv4 (REQ-V4-*) — dhcpv4.c

| ID | Source | Text | Class | Prio | Verification |
|---|---|---|---|---|---|
| REQ-V4-01 | RFC 2131 | A valid DISCOVER yields one OFFER with yiaddr inside the pool, server-id = iface IP, placeholder lease `bound=false` (dhcpv4.c:752) | functional | H | dhcpv4/t_discover_offer |
| REQ-V4-02 | RFC 2131 | REQUEST for an address not offered/held → NAK, no second lease (dhcpv4.c:1196) | functional/state | H | dhcpv4/t_request_nak_wrong_ip |
| REQ-V4-03 | RFC 2131 | INFORM → ACK with config options, yiaddr=0, no lease created (dhcpv4.c:1159,946) | functional | M | dhcpv4/t_inform_no_lease |
| REQ-V4-04 | derived/analyzer | `hlen` must not cause an out-of-bounds read of `chaddr[16]` in `odhcpd_print_mac` (dhcpv4.c:1152,1477); the BPF drops `op/htype/hlen/cookie` mismatches (dhcpv4.c:1635) | security/boundary | H | dhcpv4/t_hlen_bpf_guard (ASan) |
| REQ-V4-05 | derived | An option whose `len` overruns the payload is handled by the bounded walker (dhcpv4.h:193), no OOB, no crash | malformed | H | dhcpv4/t_option_overrun |
| REQ-V4-06 | derived | option 53 absent must not be silently treated as REQUEST in a way that mutates state unexpectedly (dhcpv4.c:911) | conformance | M | dhcpv4/t_missing_msgtype |
| REQ-V4-07 | derived | option 54 server-id of non-4-byte length must not be accepted as "addressed to us" (dhcpv4.c:1111) | conformance | M | dhcpv4/t_serverid_wronglen |
| REQ-V4-08 | derived | RELEASE/DECLINE identified only by spoofable chaddr/client-id must not let one client drop another's lease without the documented decision (dhcpv4.c:672,681) | state-abuse/security | H | dhcpv4/t_release_spoof |
| REQ-V4-09 | derived | DECLINE pins an address out of the pool for ~1h (dhcpv4.c:685); repeated DECLINE must degrade gracefully (pool-exhausted warning dhcpv4.c:560), no crash | DoS | M | dhcpv4/t_decline_pool_pin |
| REQ-V4-10 | derived | DISCOVER flood with rotating chaddr allocates at most pool-size leases, stable memory, "pool exhausted" (dhcpv4.c:560) | DoS | M | dhcpv4/t_discover_flood |
| REQ-V4-11 | known bug (our 0002) | captive-portal option built once even if PRL repeats code 114 (dhcpv4.c:1451 in loop 1225); no per-repeat alloca growth | DoS/robustness | H | dhcpv4/t_captive_portal_prl (ASan); fixed on `fixes` cfg |
| REQ-V4-12 | derived | client-id (opt 61) DUID/IAID length edges 15/16/135/136 accept/reject correctly, no over-read (dhcpv4.c:614,454) | boundary | M | dhcpv4/t_duid_iaid_bounds |
| REQ-V4-13 | RFC 2131 | unhandled/unknown message types (FORCERENEW, LEASEQUERY, 0, 200) dropped silently, no reply, no state change (dhcpv4.c:1178) | malformed/conformance | M | dhcpv4/t_msgtype_unhandled |

## Router Advertisement + NDP (REQ-RA-*, REQ-ND-*) — router.c, ndp.c

| ID | Source | Text | Class | Prio | Verification |
|---|---|---|---|---|---|
| REQ-RA-01 | RFC 4861 | A valid Router Solicitation yields an RA unicast to the RS source (router.c:1142) with correct PIO/flags/MTU | functional | H | router-ra/t_ra_solicited |
| REQ-RA-02 | RFC 4861 | Unsolicited RA is sent to ff02::1 within the configured max interval (router.c:1144,1160) | functional | M | router-ra/t_ra_unsolicited |
| REQ-RA-03 | RFC 4861 | RS with `icmp6_code != 0` or below min length is dropped (router.c:279) | malformed | M | router-ra/t_rs_bad_code / t_rs_underlength |
| REQ-RA-04 | derived | RS carrying a zero-length option must not hang/spin or misparse (router.c:298 vs the explicit guard at 1246) | malformed/DoS | H | router-ra/t_rs_zero_len_option |
| REQ-RA-05 | derived | RS whose option length runs past the packet end is rejected (`opt != end`, router.c:305), no RA, no OOB | boundary | H | router-ra/t_rs_option_overrun |
| REQ-RA-06 | RFC 4861 | RS from `::` with a source-linkaddr option is dropped; from `::` without it is served (router.c:299) | conformance | M | router-ra/t_rs_unspec_src_sllao |
| REQ-RA-07 | derived | A burst of RS from many (spoofed) sources does not crash odhcpd or exhaust resources; the solicited-RA-to-RS-source path (router.c:1142) is a known reflection primitive | DoS/security | H | router-ra/t_rs_flood_reflection |
| REQ-RA-08 | derived | (relay mode) a forwarded upstream RA with many PIOs / huge RDNSS count does not blow the stack `alloca` (router.c:1259,1308); zero-len option rejected (router.c:1246) | DoS/boundary | H | router-ra/t_relay_ra_flood (relay topo) |
| REQ-ND-01 | RFC 4861 | A Neighbor Solicitation for a proxied target yields an NA carrying the router MAC (ndp.c:434) | functional | M | ndp/t_ns_answer |
| REQ-ND-02 | RFC 4861 | NS with hoplimit≠255 or code≠0 is dropped (self-enforced, ndp.c:404) | malformed/conformance | H | ndp/t_ns_hoplimit_code |
| REQ-ND-03 | derived | NS targeting link-local/loopback/multicast, or below min length, is dropped (ndp.c:395,407) | boundary | M | ndp/t_ns_bad_target |

## ubus management (REQ-UBUS-*) — ubus.c

| ID | Source | Text | Class | Prio | Verification |
|---|---|---|---|---|---|
| REQ-UBUS-01 | internal | read methods (`ipv4leases`/`ipv6leases`/`ipv6ra`) return current state and change nothing (ubus.c:32,192,266) | functional | M | ubus/t_read_methods |
| REQ-UBUS-02 | internal | `add_lease` with valid args adds a static lease visible in `ipv4leases`; status 0 (ubus.c:324) | functional | M | ubus/t_add_lease_ok |
| REQ-UBUS-03 | derived | `add_lease` with malformed args (bad mac/ip/duid, huge arrays) → INVALID_ARGUMENT, no state change, daemon alive (ubus.c:328, config.c:636) | malformed | H | ubus/t_add_lease_malformed |
| REQ-UBUS-04 | derived/EN 303 645 | odhcpd performs no caller check; only the ubusd/rpcd ACL stands between an unprivileged local user and `add_lease` mutation — the ACL must deny unprivileged callers | security/privilege | H | ubus/t_add_lease_privilege (Local-user agent) |

## Config robustness (REQ-CFG-*) — config.c

| ID | Source | Text | Class | Prio | Verification |
|---|---|---|---|---|---|
| REQ-CFG-01 | derived | `leasetime` multiply (config.c:542) must not overflow into a tiny/wrapped lifetime; clamp sanely | boundary | H | config-robust/t_leasetime_overflow |
| REQ-CFG-02 | derived/analyzer | `dhcpv6_raw` length must match actually-decoded hex; odd/invalid hex must not emit uninitialised bytes on the wire (config.c:1486, unhexlify return ignored) | malformed/security | H | config-robust/t_dhcpv6_raw_hex |
| REQ-CFG-03 | derived | `list dnr` parser (config.c:849) survives missing priority, priority 0/70000, 300-char ADN, 500 mixed addresses, bad SvcParams, mis-ordered keys: each bad line logged+skipped, valid lines applied, no crash, no malformed DNR on wire | malformed | H | config-robust/t_dnr_list_fuzz |
| REQ-CFG-04 | derived | `config host duid` at 2/9/10/260/262 hex chars and `%iaid` forms accept/reject per DUID_MIN/MAX + even, no over-read (config.c:570) | boundary | M | config-robust/t_duid_bounds |
| REQ-CFG-05 | RFC 4861/8106 | out-of-range RA numerics (ra_mtu, ra_hoplimit, ra_lifetime, ra_maxinterval, dhcpv6_hostidlength, pd_min_len) clamp to RFC bounds + warn, never applied raw (config.c:1508) | conformance | M | config-robust/t_ra_numeric_clamp |
| REQ-CFG-06 | derived | invalid DHCPv4 pool range disables dynamic leases with a warning, static leases still served (config.c:1259) | boundary | M | config-robust/t_dhcpv4_pool_range |
| REQ-CFG-07 | reliability | a reload with one bad interface section drops that section, re-applies valid ones, no leak/crash across repeated reloads (config.c:1846,2334) | robustness | M | config-robust/t_reload_resilience |

## Leases / state files / hosts file (REQ-STATE-*) — statefiles.c

| ID | Source | Text | Class | Prio | Verification |
|---|---|---|---|---|---|
| REQ-STATE-01 | security | a hostile DHCP hostname (newline, space, control bytes) in the lease file is escaped `\xNN` and `broken\x20`-tagged, one record, no extra lines (statefiles.c:676,714) | security | H | leases/t_lease_hostname_escape |
| REQ-STATE-02 | security | no client hostname reaches the dnsmasq hosts file unless LDH-valid; the writer does no escaping and relies on the `hostname_valid` gate (statefiles.c:433,441) | security | H | leases/t_hosts_no_injection |
| REQ-STATE-03 | security/RFC 1035 | `odhcpd_hostname_valid` admits only LDH names with per-label ≤63 **and** total ≤255; today it caps the label but not the total (odhcpd.c:754) — a test asserts the total-length rule | security/conformance | H | leases/t_hostname_valid_fuzz |
| REQ-STATE-04 | robustness | a write error / ENOSPC must not replace a good lease/hosts file with a truncated one; today `finish_tmp_file` renames unconditionally while the JSON path aborts (statefiles.c:103 vs 390) | robustness | H | leases/t_statefile_enospc_atomicity (fault inject) |
| REQ-STATE-05 | robustness | lease expiry survives a wall-clock jump within tolerance; expired→0, infinite→-1 (statefiles.c:717,128) | robustness | M | leases/t_lease_time_clockjump (fake clock) |
| REQ-STATE-06 | robustness | at scale (hundreds of leases, half invalid names) the hosts file lists exactly the valid-name bound leases, lease file lists all once, change-detection does not drop updates (statefiles.c:629) | robustness | M | leases/t_many_leases_scale |
| REQ-STATE-07 | robustness | the PIO JSON state file is parsed defensively on reload: len>128, bad inet_pton, oversized arrays, missing fields all skipped, no crash/OOM (statefiles.c:227,284) | robustness | L | leases/t_pio_statefile_parse |

## Host posture baseline (REQ-HOST-*) — mandatory, Step 7

| ID | Source | Text | Class | Prio | Verification |
|---|---|---|---|---|---|
| REQ-HOST-01 | CIS/EN 303 645 | no password hash in world-readable `/etc/passwd`; no empty-password account (tapi_fs_accounts_audit) | security | H | host-baseline/t_accounts |
| REQ-HOST-02 | CIS | exactly one UID 0; no unexpected UID-0 or no-password login accounts | security | H | host-baseline/t_accounts |
| REQ-HOST-03 | CIS | no unexpected setuid/setgid/world-writable/ownerless files on the audited roots; sensitive paths (passwd/shadow/ssh/cron/boot) match the rules | security | H | host-baseline/t_fs_perms |
| REQ-HOST-04 | CIS | every process's effective UID is on the expected-root allow-list; real/effective UID disagreements are sanctioned (native /proc RPC, not `ps`) | security | H | host-baseline/t_proc_uids |

## Deployment (REQ-DEP-*) — mandatory, Step 5

| ID | Source | Text | Class | Prio | Verification |
|---|---|---|---|---|---|
| REQ-DEP-01 | deployment | odhcpd and its runtime deps (ubusd, libubox, libnl-tiny, uci) are present and resolve all shared libs on the deployed agent | installability | H | deployment/t_manifest_files |
| REQ-DEP-02 | deployment | odhcpd starts as the configured service and stays up (no restart loop) from a clean deploy | installability | H | deployment/t_service_up |
| REQ-DEP-03 | deployment | only the expected UDP ports (547/67) and RA are exposed; nothing else | security | M | deployment/t_exposure |
| REQ-DEP-04 | deployment | a smoke scenario (one DHCPv6 + one DHCPv4 exchange) succeeds against the deployed platform and the trace shows only expected exec/file/egress | observability | M | deployment/t_smoke_trace |
