/** @file
 * @brief Parse-safety: the fuzzing campaign (REQ-SEC-1, REQ-SEC-2)
 *
 * Drives the libFuzzer target the prologue built, through tapi_fuzz
 * (tsf-fuzz), under AddressSanitizer. The campaign runs single-process (not
 * forked): the tapi_fuzz built on lasirena parses the final stat:: block of
 * a single-process run, and a single-process libFuzzer saves the first
 * defect it hits as a crash-/oom-/leak- artifact under the artifact prefix.
 * The pin carries the QSDK patches (config-realloc and NDP/RA correctness),
 * none of which touch the inbound DHCPv6 message parse, so whether the
 * server request parse survives is exactly what the campaign probes. The
 * campaign "really fuzzed" if tapi_fuzz_check_progress passes OR a collected
 * crash is a real defect (a saved crash-/oom-/leak- artifact, a replay that
 * reproduced a fault, or a signature naming an odhcpd handler frame or a
 * resource fault). It fails only when neither holds, which is a harness that
 * never ran. Crashes the campaign finds are logged, not failed, and never
 * enumerated into TRC; a specific defect, if one is ever found, is guarded
 * deterministically in known-bugs (decision D7, open question OQ-3). No
 * hand-rolled fuzzer, no parsed output.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME    "parse-safety/fuzz_parse"

#include "te_config.h"

#include <string.h>

#include "tapi_test.h"
#include "te_string.h"
#include "te_vector.h"
#include "tsapi_evo.h"
#include "tapi_fuzz.h"
#include "tapi_fuzz_crash.h"
#include "tapi_cybersec.h"
#include "tsapi_agent.h"

#include "psafety.h"

/* A real 60-second libFuzzer campaign executes far more than this. */
#define FUZZ_MIN_EXECS      1000
/*
 * Coverage is NOT a reliable "did it fuzz" signal for this target. The
 * coverage allowlist narrows instrumentation to the handler graph, and the
 * handler rejects most random bytes at the same early length branch, so
 * libFuzzer grows almost no features: a run of millions of execs reports
 * zero coverage growth and no cov: line in its stat:: block. Execs is the
 * reliable signal here, so the coverage threshold is 0 and FUZZ_MIN_EXECS
 * carries the check.
 */
#define FUZZ_MIN_COVERAGE   0
#define FUZZ_SECONDS        60
/* Allocation bounds so an oversized-allocation (OOM-class) fault would abort
 * deterministically and be written as an oom- artifact (defensive; the pin
 * has no known remote parse defect). */
#define FUZZ_RSS_LIMIT_MB   2048

/*
 * Whether any collected artifact proves the harness reached and ran the
 * handler and found a real defect. A single-process libFuzzer saves the
 * first defect it hits, so a collected artifact counts when any of these
 * holds:
 *  - libFuzzer saved the input as a defect (a crash-, oom- or leak-
 *    artifact);
 *  - the replay reproduced a sanitizer error or a fatal signal
 *    (tapi_sanitizer_report::kind is not NONE);
 *  - the sanitizer signature names an odhcpd inbound-handler frame
 *    (handle_dhcpv6, handle_client_request, handle_nested_message, dhcpv6)
 *    or a resource fault the parse itself produces (stack overflow, OOM).
 * A non-reproducing non-defect (kind NONE, a content-hash artifact name)
 * does NOT count. No crash is enumerated into TRC; crashes stay logged (D7).
 */
static bool
fuzz_crash_reached_dut(te_vec *crashes)
{
    tapi_fuzz_crash *c;

    TE_VEC_FOREACH(crashes, c)
    {
        const char *sig = c->report.signature;
        const char *name = NULL;

        if (c->artifact != NULL)
        {
            name = strrchr(c->artifact, '/');
            name = (name != NULL) ? name + 1 : c->artifact;
        }

        if (name != NULL &&
            (strncmp(name, "crash-", 6) == 0 ||
             strncmp(name, "oom-", 4) == 0 ||
             strncmp(name, "leak-", 5) == 0))
            return true;

        if (c->report.kind != TAPI_SANITIZER_NONE)
            return true;

        if (sig != NULL &&
            (strstr(sig, "handle_dhcpv6") != NULL ||
             strstr(sig, "handle_client_request") != NULL ||
             strstr(sig, "handle_nested_message") != NULL ||
             strstr(sig, "dhcpv6") != NULL ||
             strstr(sig, "stack-overflow") != NULL ||
             strstr(sig, "out-of-memory") != NULL))
            return true;
    }
    return false;
}

int
main(int argc, char **argv)
{
    rcf_rpc_server      *rpcs = NULL;
    tapi_job_factory_t  *factory = NULL;
    tapi_fuzz_app       *app = NULL;
    tapi_fuzz_stats      stats;
    tapi_fuzz_opt        opt = tapi_fuzz_default_opt;
    tapi_cybersec_report progress;      /* a finding here fails the test */
    tapi_cybersec_report crashes_rep;   /* logged, never fails (D7) */
    te_vec               crashes = TE_VEC_INIT(tapi_fuzz_crash);
    te_string            verdict = TE_STRING_INIT;
    bool                 progressed;
    bool                 reached_dut;
    /*
     * Run single-process, not in fork mode. A single-process libFuzzer prints
     * the final stat:: block that every tapi_fuzz build parses, and, if it
     * hits a fault, saves the input as a crash-/oom-/leak- artifact under the
     * artifact prefix that tapi_fuzz_crashes_collect reads back. Fork mode
     * does neither, so for a clean DUT a forked run would wrongly look like
     * it never fuzzed. -malloc_limit_mb makes an oversized allocation abort
     * deterministically as a saved oom- artifact; opt.rss_limit_mb catches a
     * growing allocation.
     */
    const char          *extra_args[] = { "-malloc_limit_mb=2048" };

    TEST_START;

    tsapi_evo_analysis_hint(
        "Fuzzing campaign over the odhcpd inbound DHCPv6 message handler "
        "under AddressSanitizer, single-process. The campaign really fuzzed "
        "if it made progress or saved a real defect. Crashes are logged, not "
        "failed (decision D7).");

    tapi_cybersec_report_init(&progress);
    tapi_cybersec_report_init(&crashes_rep);

    TEST_STEP("Build a job factory on the IUT agent");
    CHECK_RC(tsapi_agent_iut_factory("pco_fuzz", &rpcs, &factory));

    TEST_STEP("Run the libFuzzer campaign single-process");
    opt.kind = TAPI_FUZZ_LIBFUZZER;
    opt.target = PSAFETY_TARGET;
    opt.corpus_dir = PSAFETY_CORPUS;
    opt.output_dir = PSAFETY_ARTIFACTS;
    opt.max_total_time = FUZZ_SECONDS;
    opt.max_len = 4096;
    opt.rss_limit_mb = FUZZ_RSS_LIMIT_MB;
    opt.workdir = TSAPI_BUILD_OUT;
    opt.extra_args = extra_args;
    opt.n_extra_args = TE_ARRAY_LEN(extra_args);
    CHECK_RC(tapi_fuzz_do(factory, &opt, (FUZZ_SECONDS + 60) * 1000, &app));

    TEST_STEP("Read the campaign statistics and the progress check");
    CHECK_RC(tapi_fuzz_get_stats(app, &stats));
    tapi_fuzz_stats_log(&stats);
    CHECK_RC(tapi_fuzz_check_progress(&stats, FUZZ_MIN_EXECS,
                                      FUZZ_MIN_COVERAGE, &progress));

    TEST_STEP("Collect and log the crashes (not a failure here, D7)");
    CHECK_RC(tapi_fuzz_crashes_collect(factory, &opt, NULL, 60000, &crashes));
    tapi_fuzz_crashes_log(&crashes);
    (void)tapi_fuzz_crashes_check(&crashes, &crashes_rep);
    tapi_cybersec_report_log(&crashes_rep);

    TEST_STEP("Verdict: the campaign really fuzzed if it progressed or saved "
              "a real defect");
    progressed = !tapi_cybersec_report_verdict(&progress,
                                               TAPI_CYBERSEC_SEV_LOW,
                                               &verdict);
    reached_dut = fuzz_crash_reached_dut(&crashes);

    if (!progressed && !reached_dut)
        TEST_VERDICT("parse-safety: the campaign neither progressed nor saved "
                     "a real defect; the harness did not run the handler");

    RING("parse-safety: campaign fuzzed (progressed=%s, defect=%s), %llu "
         "execs, coverage %llu, %llu crash artifacts",
         progressed ? "yes" : "no", reached_dut ? "yes" : "no",
         (unsigned long long)stats.execs,
         (unsigned long long)stats.coverage,
         (unsigned long long)stats.crashes);

    TEST_SUCCESS;

cleanup:

    te_string_free(&verdict);
    tapi_fuzz_crashes_free(&crashes);
    tapi_cybersec_report_free(&progress);
    tapi_cybersec_report_free(&crashes_rep);
    (void)tapi_fuzz_destroy(app);
    tsapi_agent_factory_free(rpcs, factory);

    TEST_END;
}
