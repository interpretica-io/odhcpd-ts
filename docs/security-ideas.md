# Step 3.4: security test ideas (odhcpd-ts)

Each idea becomes a test, or it is rejected with a reason. The implemented ones
are security rows in `requirements.md` and tests in a security group (Step 8).

| Idea | Source | Decision |
|---|---|---|
| Fuzz the inbound handler under ASan, seeded from one valid DHCPv6 datagram. | T1, T2, hot spot | parse-safety/fuzz_parse |
| A valid SOLICIT parses and the handler returns. | REQ-PARSE-1 | parse-safety/parse_drive (iteration: valid); deployment/smoke |
| A datagram shorter than the client header. | T1, T4, ROB-1 | parse-safety/parse_drive (iteration: short-header) |
| A bare client header with no options. | REQ-PARSE-1 boundary | parse-safety/parse_drive (iteration: no-options) |
| An option whose declared length overruns the datagram. | T1, ROB-1 | parse-safety/parse_drive (iteration: truncated-option) |
| An option declaring 0xffff bytes. | T1, ROB-1 | parse-safety/parse_drive (iteration: oversized-option) |
| An option whose data ends exactly at the datagram end. | T4, ROB-3 | parse-safety/parse_drive (iteration: option-exact-end) |
| A zero-length IA_NA option. | ROB-1 | parse-safety/parse_drive (iteration: ia-na-empty) |
| An option-request option walked for its option codes. | ROB-3 | parse-safety/parse_drive (iteration: oro) |
| A zero-length rapid-commit flag option. | REQ-PARSE-1 boundary | parse-safety/parse_drive (iteration: rapid-commit) |
| A relay-forward message wrapping an inner client message. | T3, ROB-2, RES-1 | parse-safety/parse_drive (iteration: nested-relay) |
| A client-architecture option of length 0 or 1 at the datagram end (a two-byte read with no length check). | hypothesis, T1 | parse-safety/fuzz_parse (the fuzzer targets it; unconfirmed, `findings-intake.md`) |
| Datagram content written to stdout during a parse. | OBS-1 | deployment/smoke trace |

Rejected, with reason:

| Idea | Reason rejected |
|---|---|
| The lease and address-assignment path (`dhcpv6_ia_handle_IAs`). | It needs the live lease database, config and netlink state; it is stubbed in the isolated harness, not driven (decision D10). An IA-focused rebuild would be a separate suite. |
| True relay forwarding (`relay_client_request`, `relay_server_response`). | These need the live daemon's interface tree; the fake interface is server mode, so they are linked but never executed (decision D10). The nested relay-message unwrap inside a server request (`handle_nested_message`) is in scope and tested. |
| The live DHCPv6 socket exchange, the netns bring-up, and the fake-netifd ubus provider. | The script-driven network-rig pattern this rebuild removes (decision D1, D3). |

The inbound server-request memory-safety surface is reachable from EP-1 (the
datagram), so every in-scope threat has a test above.
