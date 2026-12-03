# Step 2.2: requirements register (odhcpd-ts)

Every row is tested or excluded with a reason. The `Verification` column names
the group and the test, or states the exclusion. `traceability.md` holds the
two-way map. IDs are stable and never reused.

Classes: F functional; ROB robustness; SEC security; RES resource and capacity
limits; REL reliability and recovery; OBS observability.

| ID | Source | Text | Class | Risk | Assessment | Verification |
|---|---|---|---|---|---|---|
| REQ-PARSE-1 | RFC 8415 | The handler parses a valid DHCPv6 SOLICIT (a client header followed by options) and returns without a fault. | F | high | unambiguous, verifiable, atomic | deployment/smoke (valid SOLICIT); parse-safety/parse_drive (valid) |
| REQ-ROB-1 | derived; EN 303 645 5.13; CRA (2)(b) | On any malformed datagram (a datagram below the client header length, an option longer than the datagram, an oversized option), the handler returns without reading or writing out of bounds. | ROB | high | verifiable with ASan + a fuzz campaign | parse-safety/fuzz_parse; parse-safety/parse_drive (enum iterations) |
| REQ-ROB-2 | RFC 8415; derived; CWE-674 | A nested relay-forward message is unwrapped within bounds at each layer and the recursion terminates; no layer reads out of the datagram. | ROB/SEC | high | verifiable; the nested-unwrap class lives here | parse-safety/parse_drive (nested-relay); parse-safety/fuzz_parse |
| REQ-ROB-3 | derived; CWE-125 | An option whose data ends exactly at the datagram end, or an option read of a fixed field, does not read past the datagram. | ROB/SEC | critical | verifiable with crafted boundary options under ASan | parse-safety/parse_drive (option-exact-end, oro); parse-safety/fuzz_parse |
| REQ-RES-1 | derived; CWE-835 | A relay-forward chain does not hang; the hop count limit and the per-layer length bound the work per datagram. | RES | high | verifiable; a nested input must terminate | parse-safety/parse_drive (nested-relay); parse-safety/fuzz_parse |
| REQ-SEC-1 | threat-model T1; CRA (1)(h) | A crafted DHCPv6 datagram cannot crash the handler (availability of address and prefix service for the LAN). | SEC | critical | covered by ROB-1..3 under ASan | parse-safety/fuzz_parse |
| REQ-SEC-2 | threat-model T2; CRA (1)(h) | A crafted DHCPv6 datagram cannot read or write out of bounds in the handler (no out-of-bounds read, no out-of-bounds write). | SEC | critical | verifiable under ASan | parse-safety (ASan); parse-safety/parse_drive |
| REQ-OBS-1 | derived | The handler writes no datagram content to stdout in the build under test, and the deployment smoke parse runs traced. | OBS | low | verifiable from the trace | deployment/smoke trace |
| REQ-DEP-1 | Step 5 | The handler translation unit builds at the pin with the QSDK patches, the parse entry links into a consumer with the daemon code dropped, and the consumer resolves and runs. | installability | high | verifiable | deployment/prologue (build and link); deployment/build (artifacts) |
| REQ-BASE-1..4 | Step 7 | The agent host posture is clean: no weak password hash or duplicate root; no unexpected setuid, world-writable or ownerless file; no process runs as an unexpected UID. | SEC | medium | verifiable, each with a known-bad control | host-baseline (three checks) |

Excluded, with reason (EN 303 645 clauses that do not apply to a parse handler):

| Clause | Reason excluded |
|---|---|
| EN 303 645 5.1 (no universal default passwords) | the DUT holds no credentials and no auth surface |
| EN 303 645 5.3 (software updates) | out of scope for a source function; the recipe and the daemon own update |
| EN 303 645 5.5 (secure communication) | the transport is the daemon's socket layer, not the parse handler |

## Register assessment (2.3, whole register)

- **Domain coverage.** The single interface (`handle_dhcpv6` and the server
  request path) has functional, robustness, resource and security rows. The one
  lifecycle step under test (a handler call) has PARSE-1 and the deployment
  smoke. No interface or tested lifecycle step is without a row.
- **Input coverage.** There is no known memory-safety bug and no analyzer intake
  at this pin (recorded, `inputs.md` items 7 and 8), so there are no known-bug
  or analyzer requirement rows; the gap is stated, not hidden.
- **Risk.** The critical rows are SEC-1, SEC-2 and ROB-3. They get the deepest
  tests: the fuzz campaign under ASan and the option-boundary and nested-relay
  iterations of parse_drive.
- **Scope limit.** The lease and address-assignment path
  (`dhcpv6_ia_handle_IAs`) and true relay forwarding need the live daemon and
  are out of the isolated surface (decision D10, `open-questions.md` OQ-1).
