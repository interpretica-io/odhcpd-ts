/** @file
 * @brief odhcpd serve-live Group
 *
 * serve-live group prologue: make sure there is a Test Agent to run the
 * serve-live probe on, and skip the group otherwise.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME "serve-live/prologue"

#include "te_config.h"

#include "te_string.h"
#include "tapi_test.h"

#include "tsapi_evo.h"
#include "odhcpd_probe.h"

int
main(int argc, char **argv)
{
    te_string ta = TE_STRING_INIT;

    TEST_START;

    tsapi_evo_analysis_hint(
        "serve-live group prologue. Checking a Test Agent is available to "
        "run the serve-live probe (serve-live/run.sh).");

    TEST_STEP("Find a Test Agent");
    if (odhcpd_probe_first_ta(&ta) != 0 || ta.ptr == NULL)
        TEST_SKIP("No Test Agent to run the serve-live probe on");

    TEST_SUCCESS;

cleanup:

    te_string_free(&ta);

    TEST_END;
}
