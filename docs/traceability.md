# Traceability

Requirement → test(s), and the groups that implement them. Status:
`exists` (in the suite now), `planned` (register row written, test to be
authored in the build-out). No requirement row is without a verification;
none is excluded without a reason.

## By group (requirement IDs → test)

| Group | Requirements | Status |
|---|---|---|
| `host-baseline` | REQ-HOST-01..04 | planned (Step 7, on tsf-fs + a /proc-UID RPC) |
| `deployment` | REQ-DEP-01..04 | planned (Step 5) |
| `serve` (serve_live) | partial REQ-V6-01, malformed-input smoke | exists (9 cases) |
| `dhcpv6-safety` (dnr_flood) | F-DNR-144 | exists |
| `dhcpv6-lifecycle` | REQ-V6-01..15 | planned |
| `dhcpv6-pd` | REQ-PD-01..04 | planned |
| `dhcpv4` | REQ-V4-01..13, C-REL-SPOOF4, F-CP-114 | planned |
| `router-ra` | REQ-RA-01..08, C-RA-REFLECT, C-RS-ZEROLEN | planned |
| `ndp` | REQ-ND-01..03 | planned |
| `ubus` | REQ-UBUS-01..04 | planned |
| `config-robust` | REQ-CFG-01..07, C-RAWHEX, C-LEASETIME-OVF | planned |
| `leases` | REQ-STATE-01..07, C-HOSTLEN, C-HOSTS-RAW, C-ENOSPC | planned |

## Requirements with no test
None. Every row in `requirements.md` names a planned or existing test.

## Candidates needing dynamic confirmation
C-REL-SPOOF6, C-REL-SPOOF4, C-HOSTLEN, C-HOSTS-RAW, C-ENOSPC, C-RAWHEX,
C-LEASETIME-OVF, C-RA-REFLECT, C-RS-ZEROLEN — each has a test that will set
its status from a run on the ASan build (`findings-intake.md`).

## Build order (what turns `planned` into `exists`)
1. lib extensions: `tsapi_dhcpv4`, `tsapi_ra` builders + RPC send (the DHCPv6
   builder exists). 2. `host-baseline` + `deployment` (mandatory first groups).
3. `dhcpv6-lifecycle`, `dhcpv6-pd` (existing DHCPv6 lib). 4. `dhcpv4`,
   `router-ra`, `ndp` (new lib). 5. `ubus`, `config-robust`, `leases`.
6. tracing helper wired into every scenario (Step 9). Each group lands with
   its TRC rows; candidates get a `FAILED` row with a stable verdict until
   confirmed/fixed.
