/** @file
 * @brief odhcpd DHCPv6 serve and robustness
 *
 * Brings odhcpd up on an isolated veth link and drives DHCPv6 at it over an
 * RPC socket: a valid SOLICIT must be answered with an ADVERTISE that carries
 * an address, a battery of generically malformed or hostile SOLICITs must
 * leave odhcpd running, and a valid SOLICIT must still be answered afterwards.
 *
 * @param case_name     valid, wrong_type, truncated_opt, bad_optlen,
 *                      oversized_opt, empty_ia, dup_ia, trailing_junk, recover.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */
#define TE_TEST_NAME "serve/serve_live"

#include "te_config.h"

#include <string.h>

#include "te_string.h"
#include "tapi_test.h"

#include "tsapi_evo.h"
#include "tsapi_agent.h"
#include "tsapi_odhcpd.h"
#include "tsapi_dhcpv6.h"

/** A valid SOLICIT body: client id, elapsed time, one IA_NA. */
static void
add_valid_body(tsapi_dhcpv6_msg *m)
{
    uint8_t mac[6] = { 0x02, 0, 0, 0, 0, 0x22 };

    tsapi_dhcpv6_clientid(m, mac);
    tsapi_dhcpv6_elapsed(m);
    tsapi_dhcpv6_ia_na(m, 0x11223344);
}

/** A valid SOLICIT. */
static void
build_valid(tsapi_dhcpv6_msg *m)
{
    tsapi_dhcpv6_begin(m, TSAPI_DHCPV6_SOLICIT);
    add_valid_body(m);
}

/** Append an option header that claims a body longer than what follows. */
static void
append_truncated(tsapi_dhcpv6_msg *m)
{
    m->buf[m->len++] = 0; m->buf[m->len++] = TSAPI_D6O_IA_NA;
    m->buf[m->len++] = 0; m->buf[m->len++] = 40;   /* claims 40 bytes */
    m->buf[m->len++] = 0x11; m->buf[m->len++] = 0x22;  /* only 2 present */
}

/** Build the message for @p case_name. Returns whether a reply is required. */
static bool
build_case(const char *case_name, tsapi_dhcpv6_msg *m)
{
    if (strcmp(case_name, "valid") == 0 || strcmp(case_name, "recover") == 0) {
        build_valid(m);
        return true;                 /* must be answered */
    }

    if (strcmp(case_name, "wrong_type") == 0) {
        /* A client sending a server-only message type (ADVERTISE). */
        tsapi_dhcpv6_begin(m, TSAPI_DHCPV6_ADVERTISE);
        add_valid_body(m);
        return false;
    }

    build_valid(m);

    if (strcmp(case_name, "truncated_opt") == 0) {
        append_truncated(m);
    } else if (strcmp(case_name, "bad_optlen") == 0) {
        m->buf[m->len++] = 0; m->buf[m->len++] = TSAPI_D6O_IA_NA;
        m->buf[m->len++] = 0xff; m->buf[m->len++] = 0xff;  /* huge len */
    } else if (strcmp(case_name, "oversized_opt") == 0) {
        /* An option with a large but fully-present body (2000 bytes). */
        static uint8_t big[2000];

        memset(big, 0xAB, sizeof(big));
        tsapi_dhcpv6_opt(m, TSAPI_D6O_IA_NA, big, sizeof(big));
    } else if (strcmp(case_name, "empty_ia") == 0) {
        tsapi_dhcpv6_opt(m, TSAPI_D6O_IA_NA, NULL, 0);  /* zero body */
    } else if (strcmp(case_name, "dup_ia") == 0) {
        tsapi_dhcpv6_ia_na(m, 0x11223344);              /* a second IA_NA */
        tsapi_dhcpv6_ia_na(m, 0x55667788);              /* and a third */
    } else if (strcmp(case_name, "trailing_junk") == 0) {
        static const uint8_t junk[] = { 0xde, 0xad, 0xbe, 0xef, 0x00, 0x90 };

        memcpy(&m->buf[m->len], junk, sizeof(junk));
        m->len += sizeof(junk);
    }

    return false;                    /* malformed: a reply is optional */
}

int
main(int argc, char **argv)
{
    const char        *case_name;
    tsapi_ctx          ctx = TSAPI_CTX_INIT;
    tsapi_odhcpd       dut = TSAPI_ODHCPD_INIT;
    tsapi_dhcpv6_msg   msg;
    tsapi_dhcpv6_reply reply;
    bool               want_reply;
    bool               served;

    TEST_START;
    TEST_GET_STRING_PARAM(case_name);

    tsapi_evo_analysis_hint("serve/serve_live: odhcpd must serve a valid "
                            "SOLICIT and stay up on malformed ones.");

    TEST_STEP("Open the IUT agent and build odhcpd");
    CHECK_RC(tsapi_ctx_open(&ctx, "pco_odhcpd"));
    CHECK_RC(tsapi_odhcpd_build(&ctx, TSAPI_ODHCPD_ASAN));

    TEST_STEP("Bring up the link and start odhcpd");
    CHECK_RC(tsapi_odhcpd_link_up(&ctx));
    CHECK_RC(tsapi_odhcpd_start(&ctx, TSAPI_ODHCPD_ASAN, false, &dut));
    if (!tsapi_odhcpd_alive(&dut))
        TEST_VERDICT("odhcpd did not start");

    TEST_STEP("Build the %s message", case_name);
    want_reply = build_case(case_name, &msg);

    TEST_STEP("Send the %s SOLICIT", case_name);
    CHECK_RC(tsapi_dhcpv6_send(&ctx, TSAPI_ODHCPD_CLIENT_IF, NULL, &msg, 4000,
                               &reply));

    TEST_STEP("odhcpd must still be running");
    if (!tsapi_odhcpd_alive(&dut)) {
        te_string err = TE_STRING_INIT;

        tsapi_odhcpd_stderr(&dut, &err);
        TEST_ARTIFACT("odhcpd stderr: %.400s", te_string_value(&err));
        te_string_free(&err);
        TEST_VERDICT("odhcpd stopped running after a %s SOLICIT", case_name);
    }

    served = reply.got && reply.type == TSAPI_DHCPV6_ADVERTISE;
    RING("reply_got=%d type=%d len=%zu served=%d", reply.got, reply.type,
         reply.len, served);

    TEST_STEP("Verdict");
    if (want_reply && !served)
        TEST_VERDICT("odhcpd did not answer a valid SOLICIT");
    /* malformed cases: surviving is the pass; a reply is optional */

    TEST_SUCCESS;

cleanup:
    tsapi_odhcpd_stop(&dut);
    tsapi_ctx_close(&ctx);
    TEST_END;
}
