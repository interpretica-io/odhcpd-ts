# Step 3.1: threat model (odhcpd-ts)

## Assets

- **Address and prefix service for the LAN.** The server must keep answering. A
  crash of the handler crashes the odhcpd process and the LAN loses DHCPv6
  address and prefix delegation.
- **Integrity of the device memory.** An out-of-bounds write in the server
  process is a foothold on the gateway.
- **The host.** Memory corruption in the odhcpd process runs as the server's
  user on the gateway.

## Trust boundaries and entry points

There is one entry point under test.

- **EP-1: a DHCPv6 datagram.** odhcpd reads a DHCPv6 datagram from the LAN on
  the server port, or a relay-forward message from a relay agent. odhcpd calls
  `handle_dhcpv6` on each. The bytes are attacker-controlled: a malicious LAN
  host crafts a request, and a relay or on-path attacker crafts a relay-forward
  envelope. No device credential is needed, and the datagram reaches the
  handler before any lease policy applies.

The socket layer, the netlink and ubus integration, and the lease database
belong to the daemon, not to this handler. This suite treats the datagram
bytes as attacker-controlled and tests the handler from EP-1 inward.

## Threats per entry point (STRIDE at EP-1)

| ID | STRIDE | Threat | CWE | Pitfall (domain.md) |
|---|---|---|---|---|
| T1 | Denial of service | A crafted datagram crashes the handler (out-of-bounds read on a malformed option), stopping address service for the LAN. | CWE-125 | option length runs past the datagram |
| T2 | Elevation of privilege | A crafted datagram corrupts memory (out-of-bounds write), giving a foothold in the server process. | CWE-787 | a handler write past a buffer bound |
| T3 | Denial of service | A deeply nested relay-forward chain makes the unwrap recurse without bound or read far out of the datagram. | CWE-674, CWE-125 | nested relay-forward message |
| T4 | Tampering | A truncated datagram or an option read beyond its declared length yields a wrong decode that mis-handles a later field. | CWE-20 | truncated datagram; option over-read |

## Existing controls

- The option walk (`dhcpv6_for_each_option`) bounds every option to the
  datagram end before the option body is read, and the relay-forward handler
  enforces a hop-count limit (`DHCPV6_HOP_COUNT_LIMIT`). This suite proves the
  option-walk bound holds at the pin under a sanitizer; it does not assume it.

A claimed control is a requirement row and a test target. The option-walk bound
and the nested-unwrap termination are REQ-ROB-1, REQ-ROB-3 and REQ-ROB-2.

## Rating

| Threat | Impact | Likelihood | Rating | Depth |
|---|---|---|---|---|
| T2 | high (foothold) | medium (needs a reachable write) | critical | fuzz under ASan + option-boundary iterations |
| T1 | high (fleet DoS) | high (easy to craft) | critical | fuzz under ASan + truncated and oversized-option iterations |
| T3 | medium (DoS or deep read) | medium | high | nested-relay iteration + fuzz |
| T4 | medium (wrong decode) | low | medium | short-header and option-exact-end iterations |

The rating sets the depth. Every threat has a test or a recorded reason in
`security-ideas.md`.
