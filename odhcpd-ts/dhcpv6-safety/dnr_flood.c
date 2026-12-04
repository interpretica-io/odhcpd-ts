/** @file
 * @brief odhcpd remote stack-overflow through a repeated DNR option
 *
 * One unauthenticated DHCPv6 SOLICIT whose ORO repeats the DNR option (144)
 * makes odhcpd alloca() once per repeat with a never-reset length, so it
 * overflows its stack (crash) or returns kilobytes of uninitialised stack.
 * The test brings odhcpd up on an isolated veth link with DNR configured,
 * sends the flood from an RPC UDP socket on the agent, and checks that
 * odhcpd stays up and answers normally.
 *
 * On the sanitized master build (TE_ODHCPD_VARIANT unset) this is the open
 * bug: odhcpd crashes or leaks, so the iteration is a known FAILED. With the
 * fixes (TE_ODHCPD_VARIANT=fixes) odhcpd survives and the iteration passes.
 *
 * @param repeats   How many times the ORO repeats option 144.
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Maxim Menshikov <maxim.menshikov@interpretica.io>
 */
#define TE_TEST_NAME "dhcpv6-safety/dnr_flood"

#include "te_config.h"

#include <stdlib.h>
#include <string.h>

#include "te_string.h"
#include "tapi_test.h"

#include "tsapi_evo.h"
#include "tsapi_agent.h"
#include "tsapi_odhcpd.h"
#include "tsapi_dhcpv6.h"

/** The reply counts as a leak if it is much larger than a normal one. */
#define LEAK_THRESHOLD 1000

int
main(int argc, char **argv)
{
    int                   repeats;
    const char           *mode = getenv("TE_ODHCPD_VARIANT");
    tsapi_odhcpd_variant   variant = (mode != NULL && strcmp(mode, "fixes") == 0)
                                     ? TSAPI_ODHCPD_FIXES : TSAPI_ODHCPD_ASAN;
    tsapi_ctx             ctx = TSAPI_CTX_INIT;
    tsapi_odhcpd          dut = TSAPI_ODHCPD_INIT;
    tsapi_dhcpv6_msg      msg;
    tsapi_dhcpv6_reply    reply;
    te_string             serr = TE_STRING_INIT;
    uint8_t               mac[6] = { 0x02, 0, 0, 0, 0, 0x11 };
    bool                  alive;
    bool                  sanitizer;
    bool                  leak;

    TEST_START;
    TEST_GET_INT_PARAM(repeats);

    tsapi_evo_analysis_hint("dhcpv6-safety/dnr_flood: a DHCPv6 SOLICIT whose "
                            "ORO repeats option 144 must not crash odhcpd or "
                            "leak stack in the reply.");

    TEST_STEP("Open the IUT agent and build odhcpd (%s)",
              variant == TSAPI_ODHCPD_FIXES ? "fixes" : "master");
    CHECK_RC(tsapi_ctx_open(&ctx, "pco_odhcpd"));
    CHECK_RC(tsapi_odhcpd_build(&ctx, variant));

    TEST_STEP("Bring up the isolated veth link (idempotent; prologue did it)");
    CHECK_RC(tsapi_odhcpd_link_up(&ctx));

    TEST_STEP("Start odhcpd with DNR configured");
    CHECK_RC(tsapi_odhcpd_start(&ctx, variant, true, &dut));
    if (!tsapi_odhcpd_alive(&dut))
        TEST_VERDICT("odhcpd did not start");

    TEST_STEP("Send a SOLICIT whose ORO repeats the DNR option %d times",
              repeats);
    tsapi_dhcpv6_begin(&msg, TSAPI_DHCPV6_SOLICIT);
    tsapi_dhcpv6_clientid(&msg, mac);
    tsapi_dhcpv6_elapsed(&msg);
    tsapi_dhcpv6_oro_repeat(&msg, TSAPI_D6O_DNR, repeats);
    tsapi_dhcpv6_ia_na(&msg, 0x11223344);
    CHECK_RC(tsapi_dhcpv6_send(&ctx, TSAPI_ODHCPD_CLIENT_IF, NULL, &msg, 4000,
                               &reply));

    TEST_STEP("Check odhcpd survived and did not leak");
    alive = tsapi_odhcpd_alive(&dut);
    tsapi_odhcpd_stderr(&dut, &serr);
    sanitizer = strstr(te_string_value(&serr), "Sanitizer") != NULL ||
                strstr(te_string_value(&serr), "runtime error") != NULL;
    leak = reply.got && reply.len > LEAK_THRESHOLD;

    RING("alive=%d reply_got=%d reply_len=%zu sanitizer=%d",
         alive, reply.got, reply.len, sanitizer);
    if (sanitizer)
        TEST_ARTIFACT("sanitizer: %.400s", te_string_value(&serr));

    TEST_STEP("Verdict");
    if (!alive || sanitizer)
        TEST_VERDICT("odhcpd crashed under a repeated-DNR SOLICIT");
    if (leak)
        TEST_VERDICT("odhcpd leaked %zu bytes of stack in the DNR reply",
                     reply.len);

    TEST_SUCCESS;

cleanup:
    tsapi_odhcpd_stop(&dut);
    tsapi_ctx_close(&ctx);
    te_string_free(&serr);
    TEST_END;
}
