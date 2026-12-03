/** @file
 * @brief Known-bugs group prologue
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME    "known-bugs/prologue"

#include "te_config.h"
#include "tapi_test.h"
#include "tsapi_evo.h"

int
main(int argc, char **argv)
{
    TEST_START;

    tsapi_evo_analysis_hint(
        "Known-bugs group. No memory-safety defect reproduces in the parse "
        "path at this pin (docs/findings-intake.md), so the group records "
        "that status rather than reproducing a crash.");

    TEST_STEP("Prepare the known-bugs group");
    /* No reproduction is built; the status test records the intake result. */

    TEST_SUCCESS;

cleanup:

    TEST_END;
}
