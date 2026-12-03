/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (C) 2026 Interpretica Unipessoal Lda */
/*
 * A minimal consumer of the odhcpd inbound DHCPv6 message handler, the way
 * the daemon drives it: hand one valid DHCPv6 SOLICIT to the central
 * handler (handle_dhcpv6) on a fake server interface. It is built and
 * linked by the deployment group (decision D1) against the pinned
 * src/dhcpv6.c, with dead-code strip (decision D10), to prove the
 * translation unit builds, the inbound handler links once the daemon
 * socket setup is dropped, and a valid message parses without a fault.
 * It is not a test on its own; the smoke test runs it traced.
 *
 * The handler is static in dhcpv6.c, so this file includes the whole real
 * translation unit and the harness glue (the fake interface and the stub
 * definitions for the daemon callees). See parse-safety/odhcpd_harness.h.
 *
 * Exit 0 when the handler parsed the message and returned.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "odhcpd_harness.h"

/* The real translation unit. handle_dhcpv6 becomes visible here. */
#include "dhcpv6.c"

int
main(void)
{
    /* A valid DHCPv6 SOLICIT: the 4-byte client header (msg_type 1 and a
     * transaction id) followed by one CLIENTID option (type 1) with a
     * 10-byte DUID. */
    static const unsigned char solicit[] = {
        0x01, 0xab, 0xcd, 0xef,             /* SOLICIT, transaction id */
        0x00, 0x01, 0x00, 0x0a,             /* option CLIENTID, length 10 */
        0x00, 0x03, 0x00, 0x01,             /* DUID-LL, hw type ethernet */
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01, /* a link-layer address */
    };
    struct interface *iface = odhcpd_harness_iface();
    unsigned char     *pkt;

    pkt = (unsigned char *)malloc(sizeof(solicit));
    if (pkt == NULL)
        return 1;
    memcpy(pkt, solicit, sizeof(solicit));

    handle_dhcpv6(&odhcpd_harness_src, pkt, sizeof(solicit), iface,
                  &odhcpd_harness_dest);

    free(pkt);
    printf("consumer: the inbound handler parsed a valid SOLICIT\n");
    return 0;
}
