/** @file
 * @brief Known-bugs: status of the inbound-handler findings
 *
 * No memory-safety defect reproduces in the odhcpd inbound DHCPv6 message
 * handler at the pinned revision (docs/findings-intake.md). The ten QSDK
 * patches carried on this pin cover config-reload realloc handling and NDP
 * and router-advertisement correctness; none of them touches the inbound
 * message parse, and none fixes a remote packet memory defect. The earlier
 * odhcpd-ts suite drove the live server over a network namespace and had no
 * crisp known-bad control: its README recorded it as a liveness and
 * robustness test, not a reproduction of a defect. So there is no confirmed
 * crash to reproduce here.
 *
 * This single test records that status in the report, so the absence of a
 * reproduction is explicit rather than silent. A hypothesis the fuzz
 * campaign targets (a client-architecture option read of two bytes with no
 * length check, docs/security-ideas.md) is unconfirmed and is not asserted
 * as a defect. If a defect is later found in the inbound handler (for
 * example by the fuzz campaign, decision D7), a reproduce test is added
 * here, generating the crashing datagram at run time and never committing
 * it (decision D5), with a stable verdict that conf/trc.xml carries as
 * result="FAILED" while the defect is open.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME    "known-bugs/status"

#include "te_config.h"

#include "tapi_test.h"
#include "tsapi_evo.h"

int
main(int argc, char **argv)
{
    TEST_START;

    tsapi_evo_analysis_hint(
        "No memory-safety defect reproduces in the odhcpd inbound DHCPv6 "
        "message handler at this pin. The QSDK patches are config-reload and "
        "NDP/RA correctness fixes, not remote packet memory fixes. This test "
        "records that status.");

    TEST_STEP("Record that no inbound-handler defect reproduces at the pin");
    RING("known-bugs: no memory-safety defect reproduces in the odhcpd "
         "inbound DHCPv6 message handler at the pinned revision "
         "(docs/findings-intake.md); the group holds no reproduction");

    TEST_SUCCESS;

cleanup:

    TEST_END;
}
