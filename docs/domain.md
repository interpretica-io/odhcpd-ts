# Step 2.1: domain (odhcpd-ts)

## Product class and operating environment

odhcpd is the DHCPv6(-PD), router-advertisement and DHCPv4 server on OpenWrt
and QSDK-based broadband gateways (CPE). A Qualcomm QSDK device runs it as the
LAN-facing address and prefix server. odhcpd reads DHCPv6 datagrams from the
LAN: a SOLICIT, REQUEST, RENEW, REBIND, RELEASE, DECLINE, INFORMATION-REQUEST,
or a relay-forward message that wraps one of those. Every datagram carries a
4-byte client header and a sequence of length-prefixed options (RFC 8415), and
a relay-forward message nests an inner message inside a relay-message option.
`handle_dhcpv6` is the central handler the socket layer calls on each received
datagram; on a server-mode interface it dispatches to `handle_client_request`,
which walks the options and builds the reply.

The gateway sits at the edge of the home network. A defect in this handler runs
on every managed device in a fleet. An attacker on the LAN who can place a
crafted DHCPv6 datagram on the server port drives it. The failure ranges from a
crashed server (loss of address and prefix service for the LAN) to memory
corruption reachable from the network.

## Actors and roles

- **LAN client.** It sends a DHCPv6 request. The message bytes are
  attacker-controlled: a compromised or malicious host on the LAN crafts them.
- **Relay agent.** It forwards a client message inside a relay-forward
  envelope. The nested content is not trusted.
- **The odhcpd process.** It calls `handle_dhcpv6` in process on every received
  datagram. It crashes if the handler crashes.
- **Attacker.** Anyone who can place a crafted DHCPv6 datagram on the server
  port. No device credential is needed. The datagram reaches the handler before
  any lease policy applies.

## Interfaces

- **`handle_dhcpv6(void *addr, void *data, size_t len, struct interface *iface,
  void *dest_addr)`.** This is the untrusted-input entry under test. `data` and
  `len` are the datagram and its length; `addr` is the source address;
  `dest_addr` is the datagram destination (unicast or multicast); `iface` is
  the receiving interface. On a server-mode interface it calls
  `handle_client_request`, which parses the client header and the options. The
  wire grammar (RFC 8415) and the odhcpd option-walk macro
  (`dhcpv6_for_each_option` in `src/dhcpv6.h`) are the owner specifications.
  This path is the attack surface.
- No bus, HAL or SoC is on the isolated parse path. The ubus, netlink and uloop
  daemon code is dropped by dead-code strip (decision D10). The lease and
  address-assignment path (`dhcpv6_ia_handle_IAs` in `src/dhcpv6-ia.c`) needs
  the live lease database and is stubbed out, so it is not part of the isolated
  surface.

## Data

A DHCPv6 datagram carries a client header and option TLVs. The option walk
reads each option by its declared length. A relay-forward message nests an
inner message. A bad option length, a nested message that points past the
buffer, or an option read that exceeds its declared length becomes a
memory-safety defect if the bounds are not enforced.

## Lifecycle

1. Build. The recipe pulls the pinned source, applies the QSDK patches, and
   compiles the server.
2. Operation. The daemon calls `handle_dhcpv6` once per received datagram, for
   the life of the device.

There is no per-datagram setup beyond the receive buffer. The lifecycle this
suite tests is one handler call: build the datagram, hand it to the in-process
entry on a fake server interface, and exercise the malformed paths.

## Applicable standards and regulation

The product class (broadband CPE, sold in the EU) selects the standards.
`decisions.md` (D2) records the choice.

| Source | Why it applies | Clauses used |
|---|---|---|
| RFC 8415 | the DHCPv6 message, option and relay grammar the handler implements | the client header, the option TLV grammar, the relay-forward encapsulation, as conformance and negative requirements |
| ETSI EN 303 645 | a consumer-premises networked device | 5.6 minimise attack surface; 5.13 resilience to invalid input |
| Cyber Resilience Act, Annex I | an EU product with digital elements | (1)(h) protect integrity and availability; (2)(a) no known exploitable vulnerabilities; (2)(b) process inputs safely |
| CWE | the defect taxonomy the threats map to | CWE-125, CWE-787, CWE-674, CWE-835, CWE-20 |

A standard is a source of requirement rows in `requirements.md`. It is not a
checkbox.

## Domain pitfalls

The DUT is a hand-written C decoder over attacker-controlled datagram bytes.
Each defect class below feeds a derived requirement and a threat.

- **An option length that runs past the datagram.** The option walk reads an
  option's declared length. The macro bounds each option to the datagram end;
  a regression there is an out-of-bounds read.
- **A nested relay-forward message.** A relay-forward message wraps an inner
  message inside a relay-message option. `handle_nested_message` recurses on
  each layer. A crafted chain tests the recursion depth and the bounds at each
  layer (CWE-674).
- **An option read beyond its declared length.** A handler that reads a fixed
  field from an option without checking the option length (for example the
  2-byte client-architecture code) can read past the option. The option walk
  guarantees only the declared length is present.
- **A truncated datagram.** A datagram shorter than the client header, or one
  that ends mid-option, must be rejected, not read past its end.

These pitfalls drive the derived requirements in `requirements.md` (2.2.6) and
the threats in `threat-model.md`.
