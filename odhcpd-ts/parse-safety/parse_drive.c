/** @file
 * @brief Parse-safety: deterministic boundary and negative inputs
 *
 * Replays crafted DHCPv6 datagrams against the AddressSanitizer target one
 * at a time. A libFuzzer binary given a file argument runs that one input
 * and exits: 0 when the inbound handler handled it, non-zero when ASan or a
 * crash fired. These are the resilience cases the server request parse must
 * survive on the pinned revision: a datagram shorter than the client header,
 * a datagram with no options, an option whose declared length overruns the
 * datagram, an oversized option, an option that ends exactly at the buffer
 * end, an empty IA_NA option, an option-request option, a rapid-commit
 * option, and a nested relay-forward that wraps an inner client message
 * (REQ-ROB-1..3, REQ-RES-1). The valid SOLICIT proves the decode path
 * (REQ-PARSE-1). The option walk bounds every option to the datagram, so
 * each case is handled without a fault at this pin.
 *
 * The crafted datagram is a sequence of bytes with embedded NULs (the
 * option headers and the transaction id), so it is written to the agent
 * with tapi_file_create_by_spec_ta as one length-bounded literal chunk,
 * which is binary safe. The target is run as one program with an argv
 * array; no shell, no parsed output (decision D3). The crafted input is
 * generated at run time and never committed (decision D5).
 *
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * @author Aleksandr Terentev <aleksandr.terentev@interpretica.io>
 */

#define TE_TEST_NAME    "parse-safety/parse_drive"

#include "te_config.h"

#include <string.h>

#include "tapi_test.h"
#include "te_string.h"
#include "tsapi_evo.h"
#include "tapi_file.h"
#include "tsapi_agent.h"
#include "tsapi_build.h"

#include "psafety.h"

/* Upper bound on a crafted datagram this test builds. */
#define DRIVE_MAX 512

typedef enum drive_scenario {
    DRIVE_VALID,
    DRIVE_SHORT_HEADER,
    DRIVE_NO_OPTIONS,
    DRIVE_TRUNCATED_OPTION,
    DRIVE_OVERSIZED_OPTION,
    DRIVE_OPTION_EXACT_END,
    DRIVE_IA_NA_EMPTY,
    DRIVE_ORO,
    DRIVE_RAPID_COMMIT,
    DRIVE_NESTED_RELAY,
} drive_scenario;

#define DRIVE_SCENARIO_LIST \
    { "valid",             DRIVE_VALID             }, \
    { "short-header",      DRIVE_SHORT_HEADER      }, \
    { "no-options",        DRIVE_NO_OPTIONS        }, \
    { "truncated-option",  DRIVE_TRUNCATED_OPTION  }, \
    { "oversized-option",  DRIVE_OVERSIZED_OPTION  }, \
    { "option-exact-end",  DRIVE_OPTION_EXACT_END  }, \
    { "ia-na-empty",       DRIVE_IA_NA_EMPTY       }, \
    { "oro",               DRIVE_ORO               }, \
    { "rapid-commit",      DRIVE_RAPID_COMMIT      }, \
    { "nested-relay",      DRIVE_NESTED_RELAY      }

/* DHCPv6 message types and option codes (src/dhcpv6.h). */
#define MSG_SOLICIT       1
#define MSG_RELAY_FORW    12
#define OPT_CLIENTID      1
#define OPT_IA_NA         3
#define OPT_ORO           6
#define OPT_RELAY_MSG     9
#define OPT_RAPID_COMMIT  14

/* Append a 4-byte client header (msg_type + a 3-byte transaction id). */
static size_t
put_client_header(unsigned char *buf, size_t n, uint8_t msg_type)
{
    buf[n++] = msg_type;
    buf[n++] = 0xab; buf[n++] = 0xcd; buf[n++] = 0xef;
    return n;
}

/* Append an option header (type, len) and then @p datalen bytes of 0. */
static size_t
put_option(unsigned char *buf, size_t n, uint16_t type, uint16_t declared,
           size_t datalen)
{
    buf[n++] = (type >> 8) & 0xff; buf[n++] = type & 0xff;
    buf[n++] = (declared >> 8) & 0xff; buf[n++] = declared & 0xff;
    memset(&buf[n], 0, datalen);
    n += datalen;
    return n;
}

/*
 * Build the crafted datagram for a scenario into @p buf. Returns its length.
 */
static size_t
build_packet(drive_scenario s, unsigned char *buf)
{
    size_t n = 0;

    memset(buf, 0, DRIVE_MAX);

    switch (s)
    {
        case DRIVE_VALID:
            n = put_client_header(buf, n, MSG_SOLICIT);
            /* CLIENTID, a 10-byte DUID. */
            n = put_option(buf, n, OPT_CLIENTID, 10, 10);
            break;

        case DRIVE_SHORT_HEADER:
            /* Two bytes: shorter than the 4-byte client header. */
            buf[n++] = MSG_SOLICIT; buf[n++] = 0x00;
            break;

        case DRIVE_NO_OPTIONS:
            n = put_client_header(buf, n, MSG_SOLICIT);
            break;

        case DRIVE_TRUNCATED_OPTION:
            n = put_client_header(buf, n, MSG_SOLICIT);
            /* CLIENTID declares 200 bytes; only 3 follow. The walk stops. */
            n = put_option(buf, n, OPT_CLIENTID, 200, 3);
            break;

        case DRIVE_OVERSIZED_OPTION:
            n = put_client_header(buf, n, MSG_SOLICIT);
            /* An option declaring 0xffff bytes; the walk rejects it. */
            n = put_option(buf, n, OPT_CLIENTID, 0xffff, 4);
            break;

        case DRIVE_OPTION_EXACT_END:
            n = put_client_header(buf, n, MSG_SOLICIT);
            /* CLIENTID whose 8 data bytes end exactly at the datagram end. */
            n = put_option(buf, n, OPT_CLIENTID, 8, 8);
            break;

        case DRIVE_IA_NA_EMPTY:
            n = put_client_header(buf, n, MSG_SOLICIT);
            /* IA_NA with zero length. */
            n = put_option(buf, n, OPT_IA_NA, 0, 0);
            break;

        case DRIVE_ORO:
            n = put_client_header(buf, n, MSG_SOLICIT);
            /* ORO requesting two option codes (4 bytes). */
            n = put_option(buf, n, OPT_ORO, 4, 4);
            break;

        case DRIVE_RAPID_COMMIT:
            n = put_client_header(buf, n, MSG_SOLICIT);
            /* RAPID_COMMIT is a zero-length flag option. */
            n = put_option(buf, n, OPT_RAPID_COMMIT, 0, 0);
            break;

        case DRIVE_NESTED_RELAY:
        {
            /* A RELAY_FORW whose RELAY_MSG option wraps an inner 4-byte
             * client header: the recursive unwrap runs once. The relay
             * header is 34 bytes (msg_type, hop, link-address, peer-address)
             * before its options; build it as a client-shaped prefix plus a
             * RELAY_MSG option, which is enough for handle_nested_message. */
            size_t inner;
            buf[n++] = MSG_RELAY_FORW;   /* relay message type */
            buf[n++] = 0;                /* hop count */
            memset(&buf[n], 0, 32);      /* link-address + peer-address */
            n += 32;
            inner = 4;                   /* an inner SOLICIT client header */
            n = put_option(buf, n, OPT_RELAY_MSG, (uint16_t)inner, 0);
            buf[n++] = MSG_SOLICIT;
            buf[n++] = 0x11; buf[n++] = 0x22; buf[n++] = 0x33;
            break;
        }
    }

    return n;
}

static const char *
scenario_name(drive_scenario s)
{
    switch (s)
    {
        case DRIVE_VALID:            return "valid";
        case DRIVE_SHORT_HEADER:     return "short-header";
        case DRIVE_NO_OPTIONS:       return "no-options";
        case DRIVE_TRUNCATED_OPTION: return "truncated-option";
        case DRIVE_OVERSIZED_OPTION: return "oversized-option";
        case DRIVE_OPTION_EXACT_END: return "option-exact-end";
        case DRIVE_IA_NA_EMPTY:      return "ia-na-empty";
        case DRIVE_ORO:              return "oro";
        case DRIVE_RAPID_COMMIT:     return "rapid-commit";
        case DRIVE_NESTED_RELAY:     return "nested-relay";
    }
    return "?";
}

int
main(int argc, char **argv)
{
    rcf_rpc_server     *rpcs = NULL;
    tapi_job_factory_t *factory = NULL;
    te_string           ta = TE_STRING_INIT;
    drive_scenario      scenario;
    unsigned char       packet[DRIVE_MAX];
    size_t              len;
    const char         *target_argv[] = { PSAFETY_TARGET, PSAFETY_INPUT,
                                           NULL };
    int                 code = -1;

    TEST_START;

    TEST_STEP("Parse the scenario parameter");
    TEST_GET_ENUM_PARAM(scenario, DRIVE_SCENARIO_LIST);

    tsapi_evo_analysis_hint(
        "Deterministic boundary and negative DHCPv6 datagrams. The inbound "
        "handler must survive each one on the pinned revision (exit 0 under "
        "ASan).");

    TEST_STEP("Resolve the IUT agent and a factory");
    CHECK_RC(tsapi_agent_iut_ta(&ta));
    CHECK_RC(tsapi_agent_iut_factory("pco_drive", &rpcs, &factory));

    TEST_STEP("Build the crafted datagram and write it to the agent");
    len = build_packet(scenario, packet);
    {
        tapi_file_chunk_spec specs[] = {
            { .kind = TAPI_FILE_CHUNK_SPEC_KIND_LITERAL,
              .minlen = len, .maxlen = len,
              .u = { .spec = (const char *)packet } },
            { .kind = TAPI_FILE_CHUNK_SPEC_KIND_END },
        };
        CHECK_RC(tapi_file_create_by_spec_ta(ta.ptr, PSAFETY_INPUT, specs));
    }

    TEST_STEP("Replay the crafted datagram against the ASan target");
    CHECK_RC(tsapi_build_run_prog(factory, target_argv, &code));

    TEST_STEP("The inbound handler must have survived the datagram");
    if (code != 0)
        TEST_VERDICT("parse-safety: the inbound handler did not survive the "
                     "%s datagram (exit %d under ASan)",
                     scenario_name(scenario), code);

    RING("parse-safety: the inbound handler survived the %s datagram "
         "(exit 0, %zu bytes)", scenario_name(scenario), len);

    TEST_SUCCESS;

cleanup:

    te_string_free(&ta);
    tsapi_agent_factory_free(rpcs, factory);

    TEST_END;
}
