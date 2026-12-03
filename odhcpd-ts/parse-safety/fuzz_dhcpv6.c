/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (C) 2026 Interpretica Unipessoal Lda */
/*
 * libFuzzer target over the odhcpd inbound DHCPv6 message handler. The
 * daemon receives a DHCPv6 datagram and hands it to the central handler
 * handle_dhcpv6, which, on a server-mode interface, parses the client
 * request: the 4-byte client header, a recursive relay-message unwrap
 * (handle_nested_message), the option walk (ORO, client architecture,
 * rapid commit, DHCPv4-over-DHCPv6), and the reply build. libFuzzer
 * mutates the datagram bytes so the length checks, the option-walk bounds
 * and the nested-unwrap recursion see malformed input.
 *
 * The whole fuzzer input is treated as one received datagram. It is copied
 * into a private, exactly sized buffer so AddressSanitizer bounds the
 * datagram precisely and an overread off either end is caught.
 *
 * This file is not a TE test. The parse-safety prologue compiles it with
 * -fsanitize=fuzzer,address against the pinned src/dhcpv6.c (included here)
 * into the fuzz target that tapi_fuzz drives, with dead-code strip so only
 * the handler graph is kept (decision D10). A libFuzzer binary also replays
 * one input file given as an argument, which the boundary driver
 * (parse_drive) and the known-bugs group use.
 *
 * The handler is static, so this file includes the whole real translation
 * unit and the harness glue (the fake server interface and the stub
 * definitions for the daemon callees). See odhcpd_harness.h.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "odhcpd_harness.h"

/* The real translation unit. handle_dhcpv6 becomes visible here. */
#include "dhcpv6.c"

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct interface *iface;
    unsigned char    *pkt;

    if (size == 0)
        return 0;

    /* A private, exactly sized copy: the handler may write into the packet
     * on the relay-update path, and an exact copy lets ASan bound the
     * datagram to the fuzzer's input size. */
    pkt = (unsigned char *)malloc(size);
    if (pkt == NULL)
        return 0;
    memcpy(pkt, data, size);

    iface = odhcpd_harness_iface();
    handle_dhcpv6(&odhcpd_harness_src, pkt, size, iface,
                  &odhcpd_harness_dest);

    free(pkt);
    return 0;
}
