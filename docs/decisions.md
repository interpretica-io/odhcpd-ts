# Decisions (odhcpd-ts)

One entry per non-trivial decision. Each entry gives the context, the options,
the choice, the reason, the consequences, and how a run verifies the choice.

## D1: The DUT is a daemon, so "deployment" means build the handler unit and link

- **Context.** Step 5 wants the platform deployed through its official path and
  checked file by file. odhcpd is a daemon, not a library, and the part under
  test is the inbound message handler inside it. Building and running the full
  daemon (with ubus, netlink, uloop and the OpenWrt service wiring) is not what
  a parse-safety suite needs, and the earlier script-based suite that ran the
  live daemon in a network namespace with a fake-netifd ubus provider is the
  design this rebuild replaces.
- **Options.** (a) Skip the deployment group. Forbidden; the group is mandatory.
  (b) Build and run the full daemon with a fake ubus and a netns link. Heavy,
  off-target, and the pattern this rebuild removes. (c) Reproduce the handler's
  own build: fetch the pinned source, apply the QSDK patches, compile the
  handler translation unit the way the recipe compiles it, and link the parse
  entry into a minimal consumer, then check the produced artifacts.
- **Choice.** Option (c). The `deployment` group fetches the pinned odhcpd and
  libubox sources, applies the ten QSDK patches, compiles `src/dhcpv6.c` with
  `tapi_cc`, and links a small consumer that drives `handle_dhcpv6` with one
  valid SOLICIT. It then checks the manifest and runs a traced smoke parse (D4).
- **Reason.** This is the part of "how the product is assembled" that this repo
  owns and can reproduce with no hardware, no netns and no ubus. It catches a
  build regression, a link regression, or a handler signature change.
- **Consequences.** The install manifest is the build artifacts, not system
  files. This group does not exercise the OpenWrt cross-build, the daemon
  service wiring, or the network path. `open-questions.md` records that limit.
- **Verification.** The deployment group runs in every dispatcher run. It fails
  if the build, the link, or the smoke parse fails.

## D2: Applicable standards

- **Choice.** RFC 8415 (the DHCPv6 message, option and relay grammar), ETSI EN
  303 645 (5.6, 5.13), CRA Annex I ((1)(h), (2)(a), (2)(b)), and the CWE
  taxonomy. See `domain.md`.
- **Reason.** The DUT is broadband CPE middleware, sold in the EU, that parses
  attacker-controlled network input. The wire grammar and the input-resilience
  clauses are the ones a message handler can meet. The rest of EN 303 645
  (passwords, update, and so on) does not apply to a parse handler.
  `requirements.md` excludes those clauses with a reason.
- **Verification.** Every applicable clause has a requirement row.

## D3: Modules used, and why not a script

- **Fuzzing.** Use `tapi_fuzz` (tsf-fuzz) with a sanitizer build through
  `tapi_cc` (tsf-devtool). Do not hand-roll a `build-fuzz.sh`, a libFuzzer
  binary, and a key=value parse. The pre-skill version of this suite drove a
  live daemon with a Python DHCPv6 client, a fake-netifd ubus provider, and a
  netns harness shell script, which is the forbidden pattern. This rebuild
  replaces it.
- **Host baseline.** Use `tapi_fs` (tsf-fs) for the account audit and the
  filesystem-permission audit. Use a `tapi_rpc` walk of `/proc/<pid>/status`
  for the per-process owning-user check. No command output is parsed.
- **Build, link and smoke.** Use `tapi_cc` (tsf-devtool) on the agent. Source
  fetch and patch application run one program per step through `tapi_job` with
  an argv array and no shell; that is deployment provisioning, which the hard
  rule exempts.
- **Reporting.** Use one `tapi_cybersec_report` per security test, and
  `tapi_kernel_issues` where tsf-fs reports.
- **External chain declared.** tsf_devtool, tsf_kernel, tsf_cybersec, tsf_fs,
  tsf_fuzz (`conf/external.yml`, `conf/builder.conf`).

## D4: The tracing exception (the one accepted script)

- **Context.** Step 9 requires every scenario traced. There is no `tapi_strace`.
- **Choice.** Run `strace` as one program through `tapi_job`, with an argv array
  and no shell. Wrap the trace around the deployment smoke parse. Parse the
  output in one function in `lib/` (`tsapi_trace_*`). That function fails on any
  line it cannot parse.
- **Reason.** This is the one accepted exception class: the capability exists
  only as a program.
- **Consequences.** One parser, one decision entry. A trace it cannot read is a
  test error, never an empty-result pass.

## D5: Keep crashing inputs out of the repo

- **Context.** The ODE rule keeps crashing repro inputs out of the suite repos.
- **Choice.** The boundary driver and any reproduction build their crafted
  datagram at run time and write it to the agent. The suite commits no crashing
  corpus.
- **Reason.** No plug-and-play crashing artifact in the repo.
- **Verification.** A pre-open `grep` finds no committed corpus file.

## D6: Agent topology: one localhost IUT

- **Context.** A parse handler has no network peer of its own: the crafted
  datagram is handed to the in-process entry.
- **Choice.** Use one IUT agent on localhost. Model the remote attacker as the
  crafted DHCPv6 datagram that the test hands to the handler on a fake
  server-mode interface. That is the real reachability. The host-baseline group
  audits the IUT agent itself.
- **Consequences.** The suite needs no peer, attacker or observer agent, no
  network namespace, no veth pair, and no ubus. See `topology.md`.

## D7: What the fuzz campaign fails on

- **Context.** The ten QSDK patches on the pin do not touch the inbound parse,
  so whether the server request parse survives the campaign is exactly what the
  campaign probes. The fuzz gotcha of a knowingly-crashy pin still applies
  defensively: a harness that dies on startup would finish with no statistics
  and look like a clean run.
- **Options.** (a) Fail `fuzz_parse` on any crash. The first crash is
  nondeterministic and does not belong in a committed TRC entry. (b) Make the
  campaign assert only that it really fuzzed, log any crash, and fail only when
  the campaign neither made progress nor reached a handler frame.
- **Choice.** Option (b). The campaign runs single-process, not forked. The
  tapi_fuzz built on lasirena parses the final `stat::` block of a
  single-process run, and a single-process libFuzzer saves the first defect it
  hits as a `crash-`/`oom-`/`leak-` artifact under the artifact prefix. Fork
  mode does neither, so a forked run over a clean DUT would wrongly look like it
  never fuzzed. The iteration passes when `tapi_fuzz_check_progress` reports
  enough execs, or when a collected crash is a real defect (a saved artifact, a
  replay whose sanitizer report kind is not NONE, or a signature naming
  `handle_dhcpv6` / `handle_client_request` / `handle_nested_message` /
  `dhcpv6` or a resource fault). It fails only when neither holds, which is a
  broken harness. The campaign sets `rss_limit_mb` and `-malloc_limit_mb` so an
  oversized allocation would abort deterministically as an `oom-` artifact. The
  progress check uses an execs threshold with a coverage threshold of 0:
  coverage is not a reliable "did it fuzz" signal, because the handler rejects
  most random bytes at the same early length branch and the coverage allowlist
  narrows instrumentation to the handler graph.
- **Reason.** This keeps the "did it really fuzz" check as the pass criterion
  and keeps any nondeterministic crash out of TRC.
- **Consequences.** A brand-new crash class the fuzzer finds shows in the log
  and the report, not as an iteration failure. `open-questions.md` records that
  triaging a fuzz crash into new-versus-known is deferred (OQ-3).
- **Verification.** `fuzz_parse` fails only if the campaign neither fuzzed nor
  reached a handler frame.

## D8: host-baseline audits are informational, controls are the guarantee

- **Context.** Each host-baseline check has an audit iteration over the live
  agent host and a control iteration over a crafted fixture.
- **Choice.** The committed `conf/trc.xml` expects the audit iterations to pass,
  which is the posture of a clean target. The control iterations (an audited
  fixture with one planted weakness each) are the regression guards that fail
  deterministically if a check stops working.
- **Reason.** Baking one host's state into a portable suite would carry
  irrelevant exceptions or hide a genuine weakness.
- **Verification.** The control iterations pass; the audit iterations pass on a
  clean host and report that host's posture otherwise.

## D9: host-baseline is parked pending a skill correction

- **Context.** The owner of the internal-skill signalled that the host-baseline
  group should target the DUT, not the machine the agent runs on, and that Step
  7 as written may be wrong. See the wdmp-c-ts decision D9.
- **Choice.** Freeze the host-baseline group in its current working state,
  copied from the reference suite. Do not close its Step 7 gaps, because the
  group's subject is being redefined and that work would be thrown away. Keep
  the group present and passing its controls so the suite still builds and runs.
- **Reason.** Reworking host-baseline twice is wasted effort. The rest of the
  suite is DUT-focused.
- **Consequences.** When the corrected skill lands, rework host-baseline to its
  new definition. Until then the two audit iterations report the lab host (D8).
- **Verification.** Deferred to the corrected definition.

## D10: Isolate the inbound handler with an included TU, stubs, and dead-code strip

- **Context.** `handle_dhcpv6` and `handle_client_request` are `static` in
  `src/dhcpv6.c`, which also holds the daemon socket setup (`dhcpv6_init`,
  `dhcpv6_setup_interface`). The handler calls into other translation units
  (the lease path `dhcpv6_ia_handle_IAs`, the DHCPv4-over-DHCPv6 path
  `dhcpv4_handle_msg`, the PXE boot-URL builder, the socket send `odhcpd_send`,
  and the `odhcpd_*` and `netlink_*` accessors). Compiling the whole daemon to
  reach one handler is out of scope, and copying the handler into the suite
  would break "build it the way the recipe builds it."
- **Options.** (a) Copy the handler into the suite. Drifts from the pin,
  forbidden by the hard rule's spirit. (b) Build the whole daemon and stub
  nothing. Heavy and off-target. (c) Patch `dhcpv6.c` to un-static the entry.
  A source edit the pin should not carry. (d) Compile the real `src/dhcpv6.c`
  translation unit with `-ffunction-sections -fdata-sections`, link the
  consumer and the fuzz target with `-Wl,--gc-sections`, and reach the static
  entry by including the whole real TU into the harness
  (`#include "dhcpv6.c"`), with the daemon callees provided as stub
  definitions and a fake server interface.
- **Choice.** Option (d). Because the entry is static, the consumer
  (`deployment/consumer.c`) and the fuzz harness
  (`parse-safety/fuzz_dhcpv6.c`) each include the whole real translation unit,
  so the static `handle_dhcpv6` is reachable with no source edit. The harness
  header (`parse-safety/odhcpd_harness.h`) provides a zero-initialised
  `struct interface` in `MODE_SERVER` with a closed DHCPv6 socket fd, and stub
  definitions for the cross-unit callees the kept graph references
  (`odhcpd_send`, `odhcpd_time`, `odhcpd_urandom`,
  `odhcpd_get_interface_by_index`, `odhcpd_get_interface_dns_addr`,
  `odhcpd_get_mac`, `netlink_get_interface_addrs`, `dhcpv6_ia_handle_IAs`,
  `dhcpv4_handle_msg`, `ipv6_pxe_serve_boot_url`) plus the daemon global
  `interfaces` (an empty `avl_tree`, never iterated in server mode). The reply
  path is made inert by the stubs, so the datagram parse runs in process with
  no socket, no netlink, no ubus and no uloop. The dead-code strip then drops
  `dhcpv6_init` and `dhcpv6_setup_interface` (the daemon socket setup nothing
  here calls), so their references to `odhcpd_register`, `dhcpv6_ia_init` and
  `dhcpv6_ia_setup_interface` never need resolving. The unit is built with
  `-DDHCPV4_SUPPORT` (the QSDK option) and without `EXT_CER_ID`, and needs the
  libubox headers but no libubox library (the kept path uses only inline list
  and avl macros).
- **The fuzz target needs the coverage allowlist.** The deployment build has no
  sanitizer coverage, so `-Wl,--gc-sections` drops `dhcpv6_setup_interface`
  cleanly. The parse-safety build adds `-fsanitize=fuzzer`, whose
  SanitizerCoverage PC-table (`__sancov_pcs`) holds a pointer to every
  instrumented function, which roots `dhcpv6_setup_interface` and defeats
  gc-sections (the link then fails on its daemon callees). The fix restricts
  coverage to the handler graph with
  `-fsanitize-coverage-allowlist=parse-safety/cov-allowlist.txt`
  (`fun:handle_dhcpv6`, `fun:handle_client_request`,
  `fun:handle_nested_message`, `fun:update_nested_message`,
  `fun:dhcpv6_4o6_query`, `fun:send_reply`, `fun:LLVMFuzzerTestOneInput`), so no
  coverage reference roots the daemon socket setup and gc-sections drops it.
  `-fsanitize-address-globals-dead-stripping` is added so an ASan-registered
  global does not root a dropped function.
- **Scope of the isolated surface.** The isolated surface is the server-mode
  request parse: the client header parse, the recursive relay-message unwrap
  (`handle_nested_message`, reached from `handle_client_request`), the option
  walk, and the DHCPv4-over-DHCPv6 option extraction. The lease and
  address-assignment path (`dhcpv6_ia_handle_IAs` in `src/dhcpv6-ia.c`) needs
  the live lease database, config and netlink state, so it is stubbed, not
  isolated. True relay forwarding (`relay_client_request`,
  `relay_server_response`) is linked but never executed, because the fake
  interface is server mode; it needs the live daemon's interface tree. These
  limits are recorded in `open-questions.md` (OQ-1).
- **Reason.** This drives the real, pinned handler from the real translation
  unit, with no copy and no source edit, and keeps the daemon out of the build.
  It is the smallest linkable unit that exposes the handler, as Step 5 and the
  task ask when a daemon cannot be reduced to a library.
- **Local validation limit.** `src/dhcpv6.c` is Linux-only (it includes
  `sys/timerfd.h`, `resolv.h` with `_res`, and `netinet/ether.h`), so the full
  translation unit does not compile on the macOS workstation. The stub
  signatures, however, were checked against the real headers AS PATCHED: the
  QSDK patches 0003 and 0004 change some prototypes (for example they drop the
  `const` from `odhcpd_get_interface_dns_addr`'s first parameter), so the audit
  applies the ten patches to a fetched pinned tree first and greps the patched
  headers. `parse-safety/odhcpd_harness.h` compiles clean (clang
  `-fsyntax-only`) when it includes the PATCHED `odhcpd.h` (pin `b14cf98c` plus
  the ten patches) and the pinned libubox headers (`49056d17`), which proves
  every stub prototype matches the patched declaration verbatim (return type,
  parameters and const-qualifiers). The old `const` stub was confirmed to
  reproduce the exact conflicting-types error against the patched header, and
  the corrected stub compiles clean. The portable harness logic
  (the datagram builders) and the harness glue (against a mock daemon header)
  were run locally; the XML and the conformance gate were run locally. The full
  TU compile and the dead-code-strip link are verified by the central native
  run (`verification.md`). A stub the scan missed would surface as an undefined
  symbol at link; the fix is to stub the superset the link names.
- **Reproducible fetch.** `tsapi_build_fetch` forces the odhcpd working tree to
  exactly the pinned commit on every prepare (`git checkout --force` then
  `git reset --hard <sha>`), and `tsapi_build_apply_patches` re-applies the
  QSDK patches to that clean tree with no stamp. This is deliberate: a prepare
  that reused a `/tmp` build area left at a non-pin commit would otherwise
  compile a non-pin `odhcpd.h` (the one defect class a static-only local check
  cannot catch), and the stub prototypes, correct for the pin, would then
  conflict with the drifted header.
- **Verification.** The deployment and parse-safety prologues build with these
  flags; a link failure fails the group.
