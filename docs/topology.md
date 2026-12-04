# Agent topology

Roles are taken by role, not by name: `env.<cfg>` exports
`TE_TS_ODHCPD_TA_<ROLE>`, a `lib/` helper reads it with a default, no test
hard-codes an agent name or `127.0.0.1`. Every role is local or remote with
the same names; `conf/rcf.conf` (local) and `conf/rcf.conf.remote` (remote).

| Role | Agent (default) | Local/Remote | Priv | Used by / why separate |
|---|---|---|---|---|
| IUT | `Agt_odhcpd` (`pco_odhcpd`) | both | root | runs odhcpd + ubusd + fake-netifd; the machine under test |
| Attacker | `Agt_attacker` | both | user | unauthenticated LAN client: crafts and sends DHCPv6/DHCPv4/ICMPv6, receives replies. Must not be the IUT's loopback — a local attack is not the adjacent attacker the threat model describes |
| Local-user | `Agt_localuser` | both | non-root | ubus and file-mode / privilege-separation checks; the IUT agent runs as root, so a check done as root proves nothing about another user |
| Observer | on the link | both | — | capture on the path for the tracing layer (Step 9), not only on an endpoint |

Current state: the suite ships with the IUT role wired (`pco_odhcpd`) and the
Attacker role folded onto the same link; splitting the Attacker into its own
agent is the first topology task of the full build-out (recorded here so it is
a visible gap, not a silent co-location). On the localhost config the shared
kernel/netns makes some adjacency and privilege verdicts `not-assessed`; those
tests say so rather than pass.

The prologue checks the topology: every required role resolves to a running
agent (`rcf_get_ta_list()`), logs role → agent → local/remote → host; a
missing optional role makes dependent tests `TEST_SKIP`, a missing required
role fails the session.
