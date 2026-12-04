# master-fixes

Fixes found while testing odhcpd master, applied on top of it in the
`master-fixes` runs. One `.patch` per commit, from
`git format-patch master..<branch>`; refresh with the same command.

| Patch | Bug |
|---|---|
| 0001-dhcpv6-build-DNR-option-once-per-reply | A DHCPv6 SOLICIT whose ORO repeats option 144 (DNR) made odhcpd `alloca()` once per repeat with a never-reset length. ~700 repeats overflow the stack and kill odhcpd (root); fewer leak kilobytes of uninitialised stack in the reply. Needs DNR configured; unauthenticated. Reproducer: `dnr-flood/`. |
| 0002-dhcpv4-emit-the-captive-portal-option-once | The DHCPv4 captive-portal option is built inside the loop over the client's parameter request list, so repeating option 114 `alloca()`s the URI once per repeat (bounded, main stack). The sibling option cases already guard against repeats. |
