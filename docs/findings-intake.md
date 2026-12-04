# Findings intake

Step 3.2/3.3. Every known bug and every analysis-surfaced candidate, with a
reproduce plan, a regression-guard disposition, a variant hunt and a CWE.
Status is set by a run, not by reading — `candidate` rows need dynamic
confirmation on the ASan build before they are called bugs.

## Known / confirmed

| ID | Component | Symptom | CWE | Repro | Status / TRC |
|---|---|---|---|---|---|
| F-DNR-144 | dhcpv6.c:646 DNR build | repeated ORO option 144 → `alloca` in a loop, `dnrs_len` never reset → stack exhaustion (crash) and, with fewer repeats, an overread that leaks stack incl. the reconfigure key | CWE-674/770/908 | `dhcpv6-safety/dnr_flood` (repeats 1/700) | open upstream, fixed by `0001`; TRC FAILED on non-fixed, PASSED on `fixes`. Public PR `dhcpv6-dnr-build-once` |
| F-CP-114 | dhcpv4.c:1451 captive-portal | option 114 built inside the PRL loop, redundant `alloca`+`memcpy` per repeat (bounded, not a crash) | CWE-1050 | `dhcpv4/t_captive_portal_prl` | fixed by `0002`; TRC PASSED on `fixes` |

## Embargoed (held back from the public suite)

| ID | Component | Symptom | CWE | Status |
|---|---|---|---|---|
| F-REG-SPOOF | dhcpv6-reg.c | unauthenticated ADDR-REG-INFORM registers an on-link address with an attacker-chosen hostname | CWE-290/345 | not yet reported upstream; reproducer removed from public history (see `decisions.md` D4); conformance coverage only until disclosed |

## Candidates from this analysis (need dynamic confirmation on ASan)

| ID | Component | Hypothesis | CWE | Confirm with | Expected disposition |
|---|---|---|---|---|---|
| C-REL-SPOOF6 | dhcpv6-ia.c:1414,1656 | RELEASE/DECLINE/RENEW keyed on DUID+IAID only, no source binding → a spoofed-DUID RELEASE tears down another client's lease | CWE-290 | `dhcpv6-lifecycle/t_release_spoof`: A binds, B releases A's DUID from another source, re-check A's lease | likely confirmed; a design finding, needs upstream decision |
| C-REL-SPOOF4 | dhcpv4.c:672,681 | same for DHCPv4 RELEASE/DECLINE (chaddr/client-id spoofable) | CWE-290 | `dhcpv4/t_release_spoof` | likely confirmed; sibling of C-REL-SPOOF6 |
| C-HOSTLEN | odhcpd.c:754 | `odhcpd_hostname_valid` caps per-label (63) but not total name length (256); a long multi-label name passes and is written raw to the dnsmasq hosts file | CWE-20/150 | `leases/t_hostname_valid_fuzz` + read the hosts file via RPC | confirm whether >255 total reaches the file; if so, a real finding |
| C-HOSTS-RAW | statefiles.c:433 | the hosts-file writer does zero escaping; safety is only the external `hostname_valid` gate — defense-in-depth gap, any future ungated caller = injection | CWE-150 | `leases/t_hosts_no_injection` (negative, proves the gate holds today) | regression guard; report the missing defense-in-depth |
| C-ENOSPC | statefiles.c:103 | on fflush/fsync/fprintf error `finish_tmp_file` still fclose+rename → a truncated lease/hosts file atomically replaces a good one (JSON path aborts, text path does not) | CWE-459/393 | `leases/t_statefile_enospc_atomicity` (fault injection: full FS) | likely confirmed; data-integrity finding |
| C-RAWHEX | config.c:1486 | `dhcpv6_raw` sets `dhcpv6_raw_len = len/2` and ignores the `odhcpd_unhexlify` return; odd/invalid hex → the option claims more bytes than validly written, emitted on the wire | CWE-908/457 | `config-robust/t_dhcpv6_raw_hex` + capture the reply | confirm uninitialised bytes on the wire; if so, a disclosure finding |
| C-LEASETIME-OVF | config.c:542 | `leasetime` `strtod`→`uint32_t` then `*=60/3600/86400/604800` with no overflow guard → a wrapped tiny/huge lifetime | CWE-190 | `config-robust/t_leasetime_overflow` + observe emitted lifetime | confirm wrap; low severity but real |
| C-RA-REFLECT | router.c:1142 | solicited RA is unicast to the RS source address with no per-source rate limit → reflection/amplification primitive | CWE-406 | `router-ra/t_rs_flood_reflection` | characterize amplification factor and that the daemon survives |
| C-RS-ZEROLEN | router.c:298 | the RS option walk does not guard `opt->len==0` (the relay path does, router.c:1246) → possible non-advance/spin | CWE-835 | `router-ra/t_rs_zero_len_option` (confirm `icmpv6_for_each_option` semantics in router.h first) | confirm no spin/hang; the macro may already bound it |

## Variant hunt (the DNR bug is a sample of a class)

The DNR `alloca`-in-an-option-loop pattern (F-DNR-144) is the seed. Sibling
sites checked by the analysis: DHCPv4 captive-portal (F-CP-114, same class,
fixed by 0002); DHCPv4 DNR build (dhcpv4.c:1398, guarded by `dnrs_len>UINT8_MAX`
and not attacker-sized); RA-build allocas (config-bounded, not packet); relay
RA PIO/RDNSS `alloca` sized by attacker option counts (router.c:1259,1308 —
`router-ra/t_relay_ra_flood`). No other attacker-count `alloca`/VLA over a
client field was found in the DHCPv6/DHCPv4/RA packet paths beyond these.
