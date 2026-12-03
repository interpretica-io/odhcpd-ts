/** @file
 * @brief Deployment group prologue: fetch, patch, build, link (decision D1)
 *
 * Reproduces the inbound handler's own build on the IUT agent. It fetches
 * the pinned odhcpd and libubox sources (lib/tsapi_build), applies the QSDK
 * patches, compiles the inbound-handler translation unit (src/dhcpv6.c)
 * into an object, and links the consumer the suite ships, which includes
 * the translation unit and drives the isolated handler, with dead-code
 * strip (decision D10). A failure here is a deployment failure, not a skip
 * (decision D1, Step 5). The compilation goes through tapi_cc (tsf-devtool),
 * not a shell script (decision D3).
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME    "deployment/prologue"

#include "te_config.h"

#include <stdlib.h>

#include "tapi_test.h"
#include "te_string.h"
#include "tsapi_evo.h"
#include "tsapi_agent.h"
#include "tsapi_build.h"

#include "deploy.h"

int
main(int argc, char **argv)
{
    rcf_rpc_server     *rpcs = NULL;
    tapi_job_factory_t *factory = NULL;
    const char         *topdir = getenv("TS_TOPDIR");
    te_string           consumer_src = TE_STRING_INIT;
    te_string           harness_inc = TE_STRING_INIT;

    TEST_START;

    tsapi_evo_analysis_hint(
        "Deployment group. It reproduces the odhcpd inbound-handler build on "
        "the IUT agent (decision D1): fetch the pinned sources, apply the "
        "QSDK patches, compile src/dhcpv6.c, link the consumer that drives "
        "the isolated handler. A build or link failure fails the group.");

    TEST_STEP("Build a job factory on the IUT agent");
    CHECK_RC(tsapi_agent_iut_factory("pco_deploy", &rpcs, &factory));

    TEST_STEP("Fetch the pinned sources and apply the QSDK patches");
    if (topdir == NULL)
        TEST_FAIL("deployment: TS_TOPDIR is not set");
    CHECK_RC(tsapi_build_prepare(factory, topdir));

    TEST_STEP("Compile the inbound-handler translation unit into an object");
    CHECK_RC(tsapi_build_parse_object(factory));

    TEST_STEP("Link the consumer that drives the isolated handler");
    te_string_append(&consumer_src, "%s/odhcpd-ts/deployment/consumer.c",
                     topdir);
    te_string_append(&harness_inc, "%s/odhcpd-ts/parse-safety", topdir);
    CHECK_RC(tsapi_build_link_consumer(factory, consumer_src.ptr,
                                       harness_inc.ptr, DEPLOY_CONSUMER));

    TEST_SUCCESS;

cleanup:

    te_string_free(&consumer_src);
    te_string_free(&harness_inc);
    tsapi_agent_factory_free(rpcs, factory);

    TEST_END;
}
