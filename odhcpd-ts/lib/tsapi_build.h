/** @file
 * @brief Shared build area, source fetch and patch (decisions D1, D10)
 *
 * The deployment and parse-safety groups both build the pinned odhcpd
 * inbound DHCPv6 message handler on the IUT agent (localhost, D6). The
 * pin, the build paths, the source fetch and the QSDK patch application
 * are defined once here so the two groups cannot drift apart. The fetch
 * and the patch run one program per step through tapi_job with an argv
 * array and no shell; that is deployment provisioning, which the hard
 * rule exempts.
 *
 * The parse entry is the inbound DHCPv6 message handler in src/dhcpv6.c
 * (handle_dhcpv6 and the server-request and relay paths it dispatches to).
 * It is static, so the harness compiles the whole real translation unit by
 * including it (consumer.c and fuzz_dhcpv6.c do @c #include "dhcpv6.c"),
 * provides a fake interface and stub definitions for the daemon callees
 * that live in other translation units (odhcpd_send, dhcpv6_ia_handle_IAs,
 * dhcpv4_handle_msg, ipv6_pxe_serve_boot_url, the odhcpd_* and netlink_*
 * accessors), and isolates the handler with function sections and dead-code
 * strip (decision D10): -ffunction-sections -fdata-sections
 * -Wl,--gc-sections drop dhcpv6_init and dhcpv6_setup_interface (the daemon
 * socket setup, which nothing in the harness calls and which would need the
 * uloop and ubus daemon code), and under -fsanitize=fuzzer a coverage
 * allowlist keeps the coverage PC-table from rooting them (decision D10,
 * parse-safety/cov-allowlist.txt).
 *
 * The unit needs the libubox headers (odhcpd.h includes them) but no
 * libubox library: the inbound parse path uses only inline list and avl
 * macros, not a libubox function. libubox is checked out under the build
 * area for its headers only (decision D10). The resolver symbols the
 * search-option builder reaches (res_init, dn_comp) come from libc.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#ifndef __TSAPI_BUILD_H__
#define __TSAPI_BUILD_H__

#include "te_errno.h"
#include "tapi_job.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Shared build area on the IUT agent. */
#define TSAPI_BUILD_ROOT    "/tmp/odhcpd-ts-build"
#define TSAPI_BUILD_SRC     TSAPI_BUILD_ROOT "/src"
#define TSAPI_BUILD_OUT     TSAPI_BUILD_ROOT "/build"
#define TSAPI_ODHCPD_SRC    TSAPI_BUILD_SRC "/odhcpd"
#define TSAPI_LIBUBOX_SRC   TSAPI_BUILD_SRC "/libubox"

/* Pins (docs/inputs.md, README.md). odhcpd and libubox are at the commits
 * the QSDK win_qsdk.common.1.0.r50 manifest pins; the vendored QSDK patches
 * under dut/qsdk-r50/patches are applied to the odhcpd tree. A git checkout
 * verifies the commit, so no output is parsed. */
#define TSAPI_ODHCPD_URL    "https://git.openwrt.org/project/odhcpd.git"
#define TSAPI_ODHCPD_SHA    "b14cf98c914d8582f18c7b263814797366fa185d"
#define TSAPI_LIBUBOX_URL   "https://git.openwrt.org/project/libubox.git"
#define TSAPI_LIBUBOX_SHA   "49056d178f42da98048a5d4c23f83a6f6bc6dd80"

/* The parse translation unit and the include directories. The odhcpd src
 * dir resolves odhcpd.h, dhcpv6.h, dhcpv6-pxe.h and dhcpv4.h; the build src
 * dir resolves <libubox/...> (libubox is checked out under it). */
#define TSAPI_PARSE_TU      TSAPI_ODHCPD_SRC "/src/dhcpv6.c"
#define TSAPI_PARSE_INC     TSAPI_ODHCPD_SRC "/src"
#define TSAPI_UBOX_INC      TSAPI_BUILD_SRC
/* The compiled parse-unit object, the deployment build artifact (a compile
 * check that the real TU builds at the pin). */
#define TSAPI_PARSE_OBJ     TSAPI_BUILD_OUT "/dhcpv6.o"
/* A stamp that records the QSDK patches were applied to the source. */
#define TSAPI_PATCH_STAMP   TSAPI_ODHCPD_SRC "/.qsdk-patched"

/* The AddressSanitizer + libFuzzer target built from the harness (which
 * includes the parse unit). The parse-safety and known-bugs groups drive
 * it. */
#define TSAPI_ASAN_TARGET   TSAPI_BUILD_OUT "/fuzz_dhcpv6"
/* The libFuzzer harness source, relative to TS_TOPDIR (the suite root).
 * It does #include "dhcpv6.c" and defines the fake interface and stubs. */
#define TSAPI_FUZZ_HARNESS_REL  "odhcpd-ts/parse-safety/fuzz_dhcpv6.c"
/* The SanitizerCoverage allowlist, relative to TS_TOPDIR. It restricts
 * coverage to the inbound handler graph so the PC-table does not root the
 * daemon socket setup and gc-sections can drop it (decision D10). */
#define TSAPI_COV_ALLOWLIST_REL "odhcpd-ts/parse-safety/cov-allowlist.txt"

/**
 * Run one program with an argv array on the agent.
 *
 * @param[in]  factory  Job factory.
 * @param[in]  argv     NULL-terminated argv; argv[0] is the program.
 * @param[out] code     Exit code, or -1 if the program did not exit
 *                      normally (may be NULL).
 *
 * @return Status code of running the job, not of the program.
 */
extern te_errno tsapi_build_run_prog(tapi_job_factory_t *factory,
                                     const char **argv, int *code);

/**
 * Create the shared build area on the agent.
 *
 * @param factory       Job factory.
 *
 * @return Status code. TE_ESHCMD when mkdir failed.
 */
extern te_errno tsapi_build_mkdirs(tapi_job_factory_t *factory);

/**
 * Clone a repository (idempotent) and check out a commit.
 *
 * @param factory       Job factory.
 * @param url           Repository URL.
 * @param dir           Destination directory on the agent.
 * @param sha           Commit to check out.
 *
 * @return Status code. TE_ESHCMD when the fetch or checkout failed.
 */
extern te_errno tsapi_build_fetch(tapi_job_factory_t *factory,
                                  const char *url, const char *dir,
                                  const char *sha);

/**
 * Apply the vendored QSDK patches to the fetched odhcpd source.
 *
 * Idempotent: a stamp file records that the patches were applied, so a
 * re-run on a reused build area does not apply them twice. The patches
 * live under @c <topdir>/dut/qsdk-r50/patches.
 *
 * @param factory       Job factory.
 * @param topdir        Suite source root (TS_TOPDIR on the agent).
 *
 * @return Status code. TE_ESHCMD when a patch failed to apply.
 */
extern te_errno tsapi_build_apply_patches(tapi_job_factory_t *factory,
                                          const char *topdir);

/**
 * Fetch the pinned sources, create the build area, and apply the patches.
 *
 * Fetches odhcpd and libubox (the latter for its headers), creates the
 * build area and applies the QSDK patches. A convenience over the single
 * steps, since every build group does exactly this first.
 *
 * @param factory       Job factory.
 * @param topdir        Suite source root (TS_TOPDIR on the agent).
 *
 * @return Status code.
 */
extern te_errno tsapi_build_prepare(tapi_job_factory_t *factory,
                                    const char *topdir);

/**
 * Compile the parse translation unit into an object (decision D10).
 *
 * Compiles src/dhcpv6.c with @c -ffunction-sections @c -fdata-sections
 * into @c TSAPI_PARSE_OBJ. This is the deployment build artifact and
 * proves the inbound-handler translation unit compiles at the pin.
 *
 * @param factory       Job factory.
 *
 * @return Status code. TE_ESHCMD when the compile failed.
 */
extern te_errno tsapi_build_parse_object(tapi_job_factory_t *factory);

/**
 * Link the consumer that drives the isolated handler (decision D10).
 *
 * Compiles @p consumer_src (which includes the parse unit and defines the
 * fake interface and the daemon-callee stubs) under @c -Wl,--gc-sections,
 * so only the inbound handler graph is kept and the daemon socket setup is
 * dropped. The resolver symbols are resolved from libc (-lresolv).
 *
 * @param factory       Job factory.
 * @param consumer_src  Absolute path of the consumer source on the agent.
 * @param harness_inc   Directory holding odhcpd_harness.h on the agent
 *                      (the suite parse-safety source dir), or NULL.
 * @param out           Output path of the consumer on the agent.
 *
 * @return Status code. TE_ESHCMD when the link failed.
 */
extern te_errno tsapi_build_link_consumer(tapi_job_factory_t *factory,
                                          const char *consumer_src,
                                          const char *harness_inc,
                                          const char *out);

/**
 * Build the AddressSanitizer + libFuzzer target (decision D10).
 *
 * Compiles @p harness_src (which includes src/dhcpv6.c) under
 * @c -fsanitize=fuzzer,address with clang, with function sections and
 * @c -Wl,--gc-sections, into @p out. Coverage is restricted to the inbound
 * handler graph with @c -fsanitize-coverage-allowlist=@p cov_allowlist, so
 * the coverage PC-table does not root the daemon socket setup and
 * gc-sections drops it (decision D10). ASan globals are dead-stripped
 * (-fsanitize-address-globals-dead-stripping) for the same reason. The
 * source must already be fetched and patched (tsapi_build_prepare()).
 *
 * @param factory        Job factory.
 * @param harness_src    Absolute path of the libFuzzer harness on the agent.
 * @param cov_allowlist  Absolute path of the coverage allowlist on the agent.
 * @param out            Output path of the target on the agent.
 *
 * @return Status code. TE_ESHCMD when the build failed.
 */
extern te_errno tsapi_build_asan_target(tapi_job_factory_t *factory,
                                        const char *harness_src,
                                        const char *cov_allowlist,
                                        const char *out);

#ifdef __cplusplus
} /* extern "C" */
#endif
#endif /* !__TSAPI_BUILD_H__ */
