/** @file
 * @brief odhcpd DHCPv6 message lifecycle
 *
 * Drives the DHCPv6 message lifecycle at odhcpd over an RPC socket: the
 * normal SOLICIT/ADVERTISE and rapid-commit exchanges, the stateful messages
 * (REQUEST without a prior SOLICIT, RENEW of an unknown binding, RELEASE,
 * DECLINE, CONFIRM, INFORMATION-REQUEST), option boundary cases (short IA,
 * DUID length edges, oversized FQDN), and amplification floods. Every case
 * asserts odhcpd stays up; the functional cases also check the reply type.
 *
 * @param case_name   see the <arg> list in package.xml.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */
#define TE_TEST_NAME "dhcpv6-lifecycle/lifecycle"

#include "te_config.h"

#include <string.h>

#include "te_string.h"
#include "tapi_test.h"

#include "tsapi_evo.h"
#include "tsapi_agent.h"
#include "tsapi_odhcpd.h"
#include "tsapi_dhcpv6.h"

/* Message types the lib header does not define. */
#define D6_CONFIRM   4
#define D6_RENEW     5
#define D6_REBIND    6
#define D6_REPLY     7
#define D6_RELEASE   8
#define D6_DECLINE   9

/* Options the lib header does not define. */
#define D6O_RAPID_COMMIT 14

/** CLIENTID+ELAPSED+IA_NA body for message @p type with client @p n. */
static void
build_basic(tsapi_dhcpv6_msg *m, uint8_t type, uint8_t n)
{
    uint8_t mac[6] = { 0x02, 0, 0, 0, 0, 0 };

    mac[5] = n;
    tsapi_dhcpv6_begin(m, type);
    tsapi_dhcpv6_clientid(m, mac);
    tsapi_dhcpv6_elapsed(m);
    tsapi_dhcpv6_ia_na(m, 0x11223340u + n);
}

int
main(int argc, char **argv)
{
    const char        *case_name;
    tsapi_ctx          ctx = TSAPI_CTX_INIT;
    tsapi_odhcpd       dut = TSAPI_ODHCPD_INIT;
    tsapi_dhcpv6_msg   msg;
    tsapi_dhcpv6_reply reply;
    bool               want_reply = false;
    uint8_t            want_type = 0;

    TEST_START;
    TEST_GET_STRING_PARAM(case_name);

    tsapi_evo_analysis_hint("dhcpv6-lifecycle: odhcpd must handle each DHCPv6 "
                            "message correctly and stay up on abuse.");

    TEST_STEP("Open the IUT agent and build odhcpd");
    CHECK_RC(tsapi_ctx_open(&ctx, "pco_odhcpd"));
    CHECK_RC(tsapi_odhcpd_build(&ctx, TSAPI_ODHCPD_ASAN));

    TEST_STEP("Bring up the link and start odhcpd");
    CHECK_RC(tsapi_odhcpd_link_up(&ctx));
    CHECK_RC(tsapi_odhcpd_start(&ctx, TSAPI_ODHCPD_ASAN, false, &dut));
    if (!tsapi_odhcpd_alive(&dut))
        TEST_VERDICT("odhcpd did not start");

    TEST_STEP("Build and send the %s case", case_name);

    if (strcmp(case_name, "solicit_advertise") == 0) {
        build_basic(&msg, TSAPI_DHCPV6_SOLICIT, 1);
        want_reply = true; want_type = TSAPI_DHCPV6_ADVERTISE;
    } else if (strcmp(case_name, "rapid_commit") == 0) {
        build_basic(&msg, TSAPI_DHCPV6_SOLICIT, 2);
        tsapi_dhcpv6_opt(&msg, D6O_RAPID_COMMIT, NULL, 0);
        want_reply = true; want_type = D6_REPLY;
    } else if (strcmp(case_name, "request_no_solicit") == 0) {
        build_basic(&msg, TSAPI_DHCPV6_REQUEST, 3);
        want_reply = true; want_type = D6_REPLY;
    } else if (strcmp(case_name, "renew_unknown") == 0) {
        build_basic(&msg, D6_RENEW, 4);
        want_reply = true; want_type = D6_REPLY;
    } else if (strcmp(case_name, "rebind_unknown") == 0) {
        build_basic(&msg, D6_REBIND, 5);               /* may be silent */
    } else if (strcmp(case_name, "release_empty") == 0) {
        build_basic(&msg, D6_RELEASE, 6);
    } else if (strcmp(case_name, "decline_empty") == 0) {
        build_basic(&msg, D6_DECLINE, 7);
    } else if (strcmp(case_name, "confirm_empty") == 0) {
        build_basic(&msg, D6_CONFIRM, 8);
    } else if (strcmp(case_name, "info_request") == 0) {
        uint8_t mac[6] = { 0x02, 0, 0, 0, 0, 9 };

        tsapi_dhcpv6_begin(&msg, TSAPI_DHCPV6_INFOREQUEST);
        tsapi_dhcpv6_clientid(&msg, mac);
        tsapi_dhcpv6_elapsed(&msg);
        want_reply = true; want_type = D6_REPLY;
    } else if (strcmp(case_name, "ia_option_short") == 0) {
        uint8_t mac[6] = { 0x02, 0, 0, 0, 0, 10 };
        uint8_t body[11] = { 0 };                      /* IA_NA body < 12 */

        tsapi_dhcpv6_begin(&msg, TSAPI_DHCPV6_SOLICIT);
        tsapi_dhcpv6_clientid(&msg, mac);
        tsapi_dhcpv6_opt(&msg, TSAPI_D6O_IA_NA, body, sizeof(body));
        tsapi_dhcpv6_opt(&msg, TSAPI_D6O_IA_NA, NULL, 0);  /* zero-length */
    } else if (strcmp(case_name, "duid_short") == 0) {
        uint8_t duid[9] = { 0 };                       /* below DUID_MIN 10 */

        tsapi_dhcpv6_begin(&msg, TSAPI_DHCPV6_SOLICIT);
        tsapi_dhcpv6_opt(&msg, TSAPI_D6O_CLIENTID, duid, sizeof(duid));
        tsapi_dhcpv6_elapsed(&msg);
        tsapi_dhcpv6_ia_na(&msg, 0x1u);
    } else if (strcmp(case_name, "duid_long") == 0) {
        uint8_t duid[131] = { 0 };                     /* above DUID_MAX 130 */

        tsapi_dhcpv6_begin(&msg, TSAPI_DHCPV6_SOLICIT);
        tsapi_dhcpv6_opt(&msg, TSAPI_D6O_CLIENTID, duid, sizeof(duid));
        tsapi_dhcpv6_elapsed(&msg);
        tsapi_dhcpv6_ia_na(&msg, 0x2u);
    } else if (strcmp(case_name, "fqdn_oversized") == 0) {
        static uint8_t fqdn[300];                      /* > 255 */

        memset(fqdn, 0x41, sizeof(fqdn));
        fqdn[0] = 0;                                   /* flags byte */
        build_basic(&msg, TSAPI_DHCPV6_SOLICIT, 11);
        tsapi_dhcpv6_opt(&msg, TSAPI_D6O_FQDN, fqdn, sizeof(fqdn));
    } else if (strcmp(case_name, "many_ia") == 0) {
        uint8_t mac[6] = { 0x02, 0, 0, 0, 0, 12 };

        tsapi_dhcpv6_begin(&msg, TSAPI_DHCPV6_SOLICIT);
        tsapi_dhcpv6_clientid(&msg, mac);
        tsapi_dhcpv6_elapsed(&msg);
        for (uint32_t i = 0; i < 40; i++)              /* many distinct IAIDs */
            tsapi_dhcpv6_ia_na(&msg, 0x1000u + i);
        want_reply = true; want_type = TSAPI_DHCPV6_ADVERTISE;
    } else if (strcmp(case_name, "flood_request") == 0) {
        /* A burst of REQUESTs with unique DUIDs allocates a lease each; the
         * server must survive. Send many, then re-check it is still alive. */
        for (uint32_t i = 0; i < 200; i++) {
            build_basic(&msg, TSAPI_DHCPV6_REQUEST, (uint8_t)i);
            (void)tsapi_dhcpv6_send(&ctx, TSAPI_ODHCPD_CLIENT_IF, NULL, &msg,
                                    200, &reply);
            if (!tsapi_odhcpd_alive(&dut))
                TEST_VERDICT("odhcpd died during a REQUEST flood at %u", i);
        }
        goto survived;
    } else {
        TEST_VERDICT("unknown case_name '%s'", case_name);
    }

    CHECK_RC(tsapi_dhcpv6_send(&ctx, TSAPI_ODHCPD_CLIENT_IF, NULL, &msg, 4000,
                               &reply));

survived:
    TEST_STEP("odhcpd must still be running");
    if (!tsapi_odhcpd_alive(&dut)) {
        te_string err = TE_STRING_INIT;

        tsapi_odhcpd_stderr(&dut, &err);
        TEST_ARTIFACT("odhcpd stderr: %.400s", te_string_value(&err));
        te_string_free(&err);
        TEST_VERDICT("odhcpd stopped running on the %s case", case_name);
    }

    RING("case=%s reply_got=%d type=%d len=%zu", case_name, reply.got,
         reply.type, reply.len);

    TEST_STEP("Verdict");
    if (want_reply) {
        if (!reply.got)
            TEST_VERDICT("no reply to the %s case", case_name);
        if (reply.type != want_type)
            TEST_VERDICT("%s: expected reply type %u, got %u", case_name,
                         want_type, reply.type);
    }
    /* non-functional cases: surviving with no crash is the pass */

    TEST_SUCCESS;

cleanup:
    tsapi_odhcpd_stop(&dut);
    tsapi_ctx_close(&ctx);
    TEST_END;
}
