# Step 6: agent topology (odhcpd-ts)

See decision D6 in `decisions.md`.

| Role | Agent | Placement | Privilege | Used by | Why separate |
|---|---|---|---|---|---|
| IUT | `Agt` | local (localhost) | root (for the host-baseline reads) | all groups | the machine under test |

The DUT is a DHCPv6 message parse handler. It has no network peer, no
privileged operation of its own, and no remote attacker position that a second
agent would hold. The threat model (EP-1) is a crafted DHCPv6 datagram handed
to the in-process entry on a fake server-mode interface. The test builds that
datagram and calls the handler on the IUT agent. That is the real reachability,
so one agent is correct here.

Tests take the agent by role through the `lib/` helper (`tsapi_agent`), with the
first agent RCF reports as the IUT. No test hard-codes an agent name or a
loopback address.

What the localhost configuration cannot assess: nothing in the isolated
surface. The handler's reachability is in process, so localhost assesses it
fully. The host-baseline group audits the IUT agent itself, which is the engine
host under localhost; that is correct for a posture baseline of the machine the
suite runs on. The live-server network path (sockets, ubus state, the lease
database) that the earlier netns suite exercised is out of scope for this
parse-safety rebuild (decision D1, `open-questions.md` OQ-1).
