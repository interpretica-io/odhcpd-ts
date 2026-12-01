/** @file
 * @brief odhcpd dynamic serve-live Group
 *
 * Bring the real QSDK odhcpd server up in a network namespace, with ubusd and a
 * minimal fake-netifd ubus provider (odhcpd sources its servable IPv6 prefix
 * from netifd's ubus state, not netlink), and drive a DHCPv6 client at it over a
 * veth link (serve-live/run.sh). odhcpd's QSDK patches are config-realloc /
 * NDP-correctness rather than remote packet-parse CVEs, so this is a liveness +
 * robustness test rather than a known-bad control:
 *   - a valid SOLICIT            -> odhcpd binds :547 and serves an address
 *   - a battery of malformed
 *     SOLICITs                   -> odhcpd stays up (no crash)
 *   - a valid SOLICIT again      -> odhcpd still serves
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME "serve-live/serve_live"

#include "te_config.h"

#include <string.h>

#include "te_string.h"
#include "tapi_test.h"

#include "tsapi_evo.h"
#include "odhcpd_probe.h"

/** Read the value of a `key=value` line from @p out into @p val (vlen). */
static bool
kv_get(const char *out, const char *key, char *val, size_t vlen)
{
    const char *p = out;
    size_t      klen = strlen(key);

    while (p != NULL && *p != '\0')
    {
        if ((p == out || p[-1] == '\n') &&
            strncmp(p, key, klen) == 0 && p[klen] == '=')
        {
            const char *v = p + klen + 1;
            const char *e = strchr(v, '\n');
            size_t      n = (e != NULL) ? (size_t)(e - v) : strlen(v);

            if (n >= vlen)
                n = vlen - 1;
            memcpy(val, v, n);
            val[n] = '\0';
            return true;
        }
        p = strchr(p, '\n');
        if (p != NULL)
            p++;
    }
    return false;
}

int
main(int argc, char **argv)
{
    te_string ta = TE_STRING_INIT;
    te_string out = TE_STRING_INIT;
    char      conformant[16] = { 0 };
    char      first[16] = { 0 };
    char      survived[16] = { 0 };
    char      final[16] = { 0 };
    int       exit_code = -1;

    TEST_START;

    tsapi_evo_analysis_hint(
        "serve-live: bring the real odhcpd up in a netns with ubusd + a "
        "fake-netifd ubus provider, then drive DHCPv6 SOLICITs at it. odhcpd "
        "must bind the DHCPv6 socket, serve an address for a valid SOLICIT, "
        "stay up across a battery of malformed SOLICITs, and still serve a "
        "valid SOLICIT afterwards. A liveness + robustness test (no crisp "
        "remote control: odhcpd's QSDK patches are not remote packet bugs).");

    TEST_STEP("Find a Test Agent");
    if (odhcpd_probe_first_ta(&ta) != 0 || ta.ptr == NULL)
        TEST_SKIP("No Test Agent to run the odhcpd serve-live probe on");

    TEST_STEP("Build odhcpd + fake-netifd and drive the netns DHCPv6 exchange");
    CHECK_RC(odhcpd_probe_run(ta.ptr, "serve-live/run.sh", "default", 1200000,
                              &out, &exit_code));

    if (!kv_get(out.ptr != NULL ? out.ptr : "", "conformant", conformant,
                sizeof(conformant)))
        TEST_FAIL("odhcpd serve-live probe produced no conformant result "
                  "(did the DUT build, fake-netifd compile, or netns bring-up fail?)");

    (void)kv_get(out.ptr ? out.ptr : "", "first_served", first, sizeof(first));
    (void)kv_get(out.ptr ? out.ptr : "", "survived_battery", survived, sizeof(survived));
    (void)kv_get(out.ptr ? out.ptr : "", "final_served", final, sizeof(final));

    RING("serve-live: first_served=%s survived_battery=%s final_served=%s "
         "conformant=%s", first, survived, final, conformant);

    TEST_STEP("Verdict");
    if (strcmp(conformant, "yes") != 0)
        TEST_FAIL("odhcpd serve-live non-conformant "
                  "(first_served=%s survived_battery=%s final_served=%s)",
                  first, survived, final);

    TEST_SUCCESS;

cleanup:

    te_string_free(&ta);
    te_string_free(&out);

    TEST_END;
}
