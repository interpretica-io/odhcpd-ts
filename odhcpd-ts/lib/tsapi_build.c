/** @file
 * @brief Shared build area, source fetch and patch (decisions D1, D10)
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#include "te_config.h"

#include <string.h>

#include "te_defs.h"
#include "te_errno.h"
#include "te_string.h"
#include "logger_api.h"
#include "tapi_job.h"
#include "tapi_cc.h"
#include "tapi_devtool.h"
#include "tapi_fs.h"

#include "tsapi_build.h"

/* A build step may be slow; borrow the devtool default generously. */
#define TSAPI_BUILD_TIMEOUT_MS  300000

/* The vendored QSDK patches, applied in order to the odhcpd tree. */
static const char *const tsapi_qsdk_patches[] = {
    "dut/qsdk-r50/patches/0001-ndp-Allow-NS-loopback-for-master-iface.patch",
    "dut/qsdk-r50/patches/0002-router-fix-SLAAC-on-subnets-64.patch",
    "dut/qsdk-r50/patches/0003-ndp-fix-macOS-IPv6-compatibility-by-using-link-local.patch",
    "dut/qsdk-r50/patches/0004-odhcpd-fix-a-compilation-error.patch",
    "dut/qsdk-r50/patches/0005-config-fix-memleak-during-odhcpd-reload.patch",
    "dut/qsdk-r50/patches/0006-ndp-correctness-fix-for-BPF-filter.patch",
    "dut/qsdk-r50/patches/0007-config-fix-S-NTP-realloc-handling.patch",
    "dut/qsdk-r50/patches/0008-config-fix-realloc-handling-for-the-upstream-option.patch",
    "dut/qsdk-r50/patches/0009-config-fix-realloc-error-handling-for-dhcpv6_raw-opt.patch",
    "dut/qsdk-r50/patches/0010-config-handle-realloc-failure-in-piofolder-parsing.patch",
};

te_errno
tsapi_build_run_prog(tapi_job_factory_t *factory, const char **argv,
                     int *code)
{
    tapi_job_t             *job = NULL;
    tapi_job_status_t       status = { .type = TAPI_JOB_STATUS_UNKNOWN };
    tapi_job_simple_desc_t  desc = {
        .program = argv[0],
        .argv = argv,
        .job_loc = &job,
    };
    te_errno rc;

    rc = tapi_job_simple_create(factory, &desc);
    if (rc != 0)
        return rc;
    rc = tapi_job_start(job);
    if (rc == 0)
        rc = tapi_job_wait(job, TSAPI_BUILD_TIMEOUT_MS, &status);
    if (rc == 0 && code != NULL)
        *code = (status.type == TAPI_JOB_STATUS_EXITED) ? status.value : -1;
    (void)tapi_job_destroy(job, TSAPI_BUILD_TIMEOUT_MS);
    return rc;
}

te_errno
tsapi_build_mkdirs(tapi_job_factory_t *factory)
{
    const char *argv[] = { "mkdir", "-p", TSAPI_BUILD_SRC, TSAPI_BUILD_OUT,
                           NULL };
    int      code = -1;
    te_errno rc;

    rc = tsapi_build_run_prog(factory, argv, &code);
    if (rc != 0)
        return rc;
    if (code != 0)
    {
        ERROR("mkdir of the build area exited %d", code);
        return TE_RC(TE_TAPI, TE_ESHCMD);
    }
    return 0;
}

te_errno
tsapi_build_fetch(tapi_job_factory_t *factory, const char *url,
                  const char *dir, const char *sha)
{
    const char *clone[] = { "git", "clone", "--quiet", url, dir, NULL };
    /* -f (force): discard any working-tree changes a prior run left, so a
     * pre-existing clone cannot keep the tree off the pin. */
    const char *checkout[] = { "git", "-C", dir, "checkout", "--force",
                               "--quiet", sha, NULL };
    const char *fetch_sha[] = { "git", "-C", dir, "fetch", "--quiet",
                                "origin", sha, NULL };
    const char *reset_hard[] = { "git", "-C", dir, "reset", "--quiet",
                                 "--hard", sha, NULL };
    int      code = -1;
    te_errno rc;

    /* A re-run finds the directory already cloned; that is not an error. A
     * pre-existing clone may be at the wrong commit (a leftover /tmp build
     * area, the old suite's cache, a partial run). The steps below force the
     * working tree to exactly the pin regardless of its prior state, so the
     * compile can never see a non-pin odhcpd.h. */
    (void)tsapi_build_run_prog(factory, clone, &code);

    /* Best-effort: make sure the pinned object is present (a shallow or
     * stale clone may lack it). A full clone already has it. */
    (void)tsapi_build_run_prog(factory, fetch_sha, &code);

    rc = tsapi_build_run_prog(factory, checkout, &code);
    if (rc == 0 && code != 0)
    {
        /* The object was not present; fetch it explicitly and retry. */
        rc = tsapi_build_run_prog(factory, fetch_sha, &code);
        if (rc == 0 && code != 0)
            rc = TE_RC(TE_TAPI, TE_ESHCMD);
        if (rc != 0)
        {
            ERROR("cannot fetch %s at %s (exit %d)", url, sha, code);
            return rc;
        }
        rc = tsapi_build_run_prog(factory, checkout, &code);
        if (rc == 0 && code != 0)
            rc = TE_RC(TE_TAPI, TE_ESHCMD);
    }
    if (rc != 0)
    {
        ERROR("cannot checkout %s at %s (exit %d)", url, sha, code);
        return rc;
    }

    /* Force the tracked tree to exactly the pin. This reverts any QSDK
     * patches a prior prepare applied, so apply_patches re-applies them to a
     * clean pinned tree (it no longer trusts a stamp). This is what makes the
     * build reproducible across a reused /tmp build area. */
    rc = tsapi_build_run_prog(factory, reset_hard, &code);
    if (rc == 0 && code != 0)
        rc = TE_RC(TE_TAPI, TE_ESHCMD);
    if (rc != 0)
    {
        ERROR("cannot reset %s to %s (exit %d)", dir, sha, code);
        return rc;
    }
    return 0;
}

te_errno
tsapi_build_apply_patches(tapi_job_factory_t *factory, const char *topdir)
{
    size_t        i;
    int           code = -1;
    te_errno      rc = 0;

    /* tsapi_build_fetch resets the tree to a clean pinned checkout before
     * this runs, so the patches always apply to clean source and there is no
     * stamp to consult. patch -p1 would fail on an already-patched tree, but
     * the reset guarantees a clean tree every prepare. */
    for (i = 0; i < TE_ARRAY_LEN(tsapi_qsdk_patches); i++)
    {
        te_string   path = TE_STRING_INIT;
        const char *argv[] = { "patch", "-p1", "-d", TSAPI_ODHCPD_SRC,
                               "-i", NULL, NULL };

        te_string_append(&path, "%s/%s", topdir, tsapi_qsdk_patches[i]);
        argv[5] = path.ptr;

        rc = tsapi_build_run_prog(factory, argv, &code);
        if (rc == 0 && code != 0)
            rc = TE_RC(TE_TAPI, TE_ESHCMD);
        if (rc != 0)
        {
            ERROR("cannot apply %s (exit %d)", path.ptr, code);
            te_string_free(&path);
            return rc;
        }
        te_string_free(&path);
    }

    return rc;
}

te_errno
tsapi_build_prepare(tapi_job_factory_t *factory, const char *topdir)
{
    te_errno rc;

    rc = tsapi_build_mkdirs(factory);
    if (rc != 0)
        return rc;
    rc = tsapi_build_fetch(factory, TSAPI_ODHCPD_URL, TSAPI_ODHCPD_SRC,
                           TSAPI_ODHCPD_SHA);
    if (rc != 0)
        return rc;
    /* libubox is needed for its headers only (decision D10). */
    rc = tsapi_build_fetch(factory, TSAPI_LIBUBOX_URL, TSAPI_LIBUBOX_SRC,
                           TSAPI_LIBUBOX_SHA);
    if (rc != 0)
        return rc;
    return tsapi_build_apply_patches(factory, topdir);
}

te_errno
tsapi_build_parse_object(tapi_job_factory_t *factory)
{
    const char *sources[] = { TSAPI_PARSE_TU };
    const char *includes[] = { TSAPI_PARSE_INC, TSAPI_UBOX_INC };
    const char *defines[] = { "_GNU_SOURCE", "DHCPV4_SUPPORT" };
    const char *cflags[] = { "-ffunction-sections", "-fdata-sections",
                             "-Wno-error" };
    tapi_cc_opt  opt = tapi_cc_default_opt;
    tapi_cc_app *app = NULL;
    te_errno     rc;

    opt.sources = sources;
    opt.n_sources = TE_ARRAY_LEN(sources);
    opt.include_dirs = includes;
    opt.n_include_dirs = TE_ARRAY_LEN(includes);
    opt.defines = defines;
    opt.n_defines = TE_ARRAY_LEN(defines);
    opt.cflags = cflags;
    opt.n_cflags = TE_ARRAY_LEN(cflags);
    opt.compile_only = true;
    opt.std = "gnu99";
    opt.output = TSAPI_PARSE_OBJ;
    opt.workdir = TSAPI_BUILD_OUT;

    rc = tapi_cc_do(factory, &opt, TAPI_DEVTOOL_TIMEOUT_MS, &app);
    (void)tapi_cc_destroy(app);
    return rc;
}

te_errno
tsapi_build_link_consumer(tapi_job_factory_t *factory,
                          const char *consumer_src, const char *harness_inc,
                          const char *out)
{
    /* consumer_src does #include "dhcpv6.c", so the TU is not a separate
     * source here; the whole real translation unit compiles in one TU and
     * gc-sections drops the daemon socket setup. harness_inc resolves
     * odhcpd_harness.h, which lives in the parse-safety source dir. */
    const char *sources[] = { consumer_src };
    const char *includes[3];
    const char *defines[] = { "_GNU_SOURCE", "DHCPV4_SUPPORT" };
    const char *cflags[] = { "-ffunction-sections", "-fdata-sections",
                             "-Wno-error" };
    const char *ldflags[] = { "-Wl,--gc-sections", "-lresolv" };
    tapi_cc_opt  opt = tapi_cc_default_opt;
    tapi_cc_app *app = NULL;
    size_t       n_inc = 0;
    te_errno     rc;

    includes[n_inc++] = TSAPI_PARSE_INC;
    includes[n_inc++] = TSAPI_UBOX_INC;
    if (harness_inc != NULL)
        includes[n_inc++] = harness_inc;

    opt.sources = sources;
    opt.n_sources = TE_ARRAY_LEN(sources);
    opt.include_dirs = includes;
    opt.n_include_dirs = n_inc;
    opt.defines = defines;
    opt.n_defines = TE_ARRAY_LEN(defines);
    opt.cflags = cflags;
    opt.n_cflags = TE_ARRAY_LEN(cflags);
    opt.ldflags = ldflags;
    opt.n_ldflags = TE_ARRAY_LEN(ldflags);
    opt.std = "gnu99";
    opt.output = out;
    opt.workdir = TSAPI_BUILD_OUT;

    rc = tapi_cc_do(factory, &opt, TAPI_DEVTOOL_TIMEOUT_MS, &app);
    (void)tapi_cc_destroy(app);
    return rc;
}

te_errno
tsapi_build_asan_target(tapi_job_factory_t *factory, const char *harness_src,
                        const char *cov_allowlist, const char *out)
{
    /* harness_src does #include "dhcpv6.c"; one TU, dead-code stripped. */
    const char *sources[] = { harness_src };
    const char *includes[] = { TSAPI_PARSE_INC, TSAPI_UBOX_INC };
    const char *defines[] = { "_GNU_SOURCE", "DHCPV4_SUPPORT" };
    /*
     * Coverage is restricted to the inbound handler graph (the last cflag).
     * Without it the coverage PC-table holds a pointer to every function in
     * dhcpv6.c, which roots dhcpv6_init and dhcpv6_setup_interface so
     * -Wl,--gc-sections cannot drop them and their daemon callees
     * (odhcpd_register, dhcpv6_ia_init, uloop) fail the link. ASan globals
     * are dead-stripped so a static table does not root a dropped function.
     * See decision D10 and parse-safety/cov-allowlist.txt.
     */
    te_string    allow_flag = TE_STRING_INIT;
    const char  *cflags[7];
    const char  *ldflags[] = { "-Wl,--gc-sections", "-lresolv" };
    tapi_cc_opt  opt = tapi_cc_default_opt;
    tapi_cc_app *app = NULL;
    te_errno     rc;

    te_string_append(&allow_flag, "-fsanitize-coverage-allowlist=%s",
                     cov_allowlist);
    cflags[0] = "-fsanitize=fuzzer,address";
    cflags[1] = "-fno-omit-frame-pointer";
    cflags[2] = "-fsanitize-address-globals-dead-stripping";
    cflags[3] = "-ffunction-sections";
    cflags[4] = "-fdata-sections";
    cflags[5] = "-Wno-error";
    cflags[6] = allow_flag.ptr;

    opt.sources = sources;
    opt.n_sources = TE_ARRAY_LEN(sources);
    opt.include_dirs = includes;
    opt.n_include_dirs = TE_ARRAY_LEN(includes);
    opt.defines = defines;
    opt.n_defines = TE_ARRAY_LEN(defines);
    opt.cflags = cflags;
    opt.n_cflags = TE_ARRAY_LEN(cflags);
    opt.ldflags = ldflags;
    opt.n_ldflags = TE_ARRAY_LEN(ldflags);
    opt.compiler = "clang";      /* -fsanitize=fuzzer is a clang feature */
    opt.std = "gnu99";
    opt.debug = true;
    opt.opt_level = "1";
    opt.output = out;
    opt.workdir = TSAPI_BUILD_OUT;

    rc = tapi_cc_do(factory, &opt, TAPI_DEVTOOL_TIMEOUT_MS, &app);
    (void)tapi_cc_destroy(app);
    te_string_free(&allow_flag);
    return rc;
}
