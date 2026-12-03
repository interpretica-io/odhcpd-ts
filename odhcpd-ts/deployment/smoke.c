/** @file
 * @brief Deployment: traced smoke parse (REQ-PARSE-1, REQ-OBS-1)
 *
 * Runs the consumer the prologue built. The consumer hands a valid DHCPv6
 * SOLICIT to the isolated inbound handler and exits 0 when the handler
 * parses it and returns. The run is traced (decision D4): tsapi_trace_run
 * runs it under strace and parses the trace, so the scenario is observed
 * and a trace it cannot read is a test error. The consumer embeds the
 * dead-stripped handler, so a link or load failure fails here too.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME    "deployment/smoke"

#include "te_config.h"

#include "tapi_test.h"
#include "tsapi_evo.h"
#include "tapi_job.h"
#include "tapi_devtool.h"
#include "tsapi_agent.h"
#include "tsapi_trace.h"

#include "deploy.h"

int
main(int argc, char **argv)
{
    rcf_rpc_server     *rpcs = NULL;
    tapi_job_factory_t *factory = NULL;
    const char         *target[] = { DEPLOY_CONSUMER, NULL };
    int                 exit_code = -1;
    size_t              n_syscalls = 0;

    TEST_START;

    tsapi_evo_analysis_hint(
        "Traced smoke parse. The consumer parses a valid DHCPv6 SOLICIT "
        "under strace; it must exit 0 and the trace must be readable "
        "(REQ-PARSE-1, REQ-OBS-1).");

    TEST_STEP("Build a job factory on the IUT agent");
    CHECK_RC(tsapi_agent_iut_factory("pco_deploy_smoke", &rpcs, &factory));

    TEST_STEP("Run the consumer under strace and parse the trace");
    CHECK_RC(tsapi_trace_run(factory, target, TAPI_DEVTOOL_TIMEOUT_MS,
                             &exit_code, &n_syscalls));

    TEST_STEP("Check the consumer parsed the message and was observed");
    if (exit_code != 0)
        TEST_VERDICT("deployment: the consumer exited %d, not 0 "
                     "(the handler did not parse a valid SOLICIT, or the "
                     "translation unit did not link)", exit_code);
    if (n_syscalls == 0)
        TEST_VERDICT("deployment: the smoke parse produced no trace");

    RING("deployment: traced smoke parse clean, %zu trace lines",
         n_syscalls);

    TEST_SUCCESS;

cleanup:

    tsapi_agent_factory_free(rpcs, factory);

    TEST_END;
}
