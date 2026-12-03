/* SPDX-License-Identifier: Apache-2.0 */
/* Copyright (C) 2026 Interpretica Unipessoal Lda */
/*
 * Shared harness glue for isolating the odhcpd inbound DHCPv6 message
 * handler out of the daemon. The deployment consumer and the libFuzzer
 * target both include this header and then do #include "dhcpv6.c", so the
 * whole real translation unit compiles in one unit and its static entry
 * (handle_dhcpv6) is reachable from the harness. Dead-code strip
 * (-Wl,--gc-sections) drops dhcpv6_init and dhcpv6_setup_interface, the
 * daemon socket setup that nothing here calls (decision D10); under
 * -fsanitize=fuzzer a coverage allowlist keeps the coverage PC-table from
 * rooting them (parse-safety/cov-allowlist.txt).
 *
 * This header provides what the kept handler graph needs and the daemon
 * would otherwise provide:
 *  - stub definitions for the callees that live in other translation units
 *    (the lease/IA path, the DHCPv4-over-DHCPv6 path, the PXE boot-URL
 *    builder, the socket send, and the odhcpd_* and netlink_* accessors).
 *    The handler reads the inbound message and builds a reply; the stubs
 *    make the reply path inert so the message parse runs in process with
 *    no socket, no netlink, no ubus and no uloop. The stub set is from a
 *    static scan of the cross-unit calls dhcpv6.c makes in this build
 *    (no EXT_CER_ID); a central link may surface a slightly larger,
 *    toolchain-dependent set, which is stubbed the same way;
 *  - a fake server interface, zero-initialised and set to MODE_SERVER with
 *    a name and a closed DHCPv6 socket fd, so odhcpd_send is never asked to
 *    write a real descriptor.
 *
 * The stubs have external linkage to match the extern declarations in
 * odhcpd.h; each consumer is its own executable, so there is no multiple
 * definition across the suite.
 */

#ifndef __ODHCPD_HARNESS_H__
#define __ODHCPD_HARNESS_H__

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/uio.h>

#include "odhcpd.h"
#include "dhcpv6.h"
#ifdef DHCPV4_SUPPORT
#include "dhcpv4.h"
#endif

/* ---- daemon callees stubbed out so the reply path is inert ---- */

ssize_t
odhcpd_send(int socket, struct sockaddr_in6 *dest, struct iovec *iov,
            size_t iov_len, const struct interface *iface)
{
    (void)socket; (void)dest; (void)iov; (void)iov_len; (void)iface;
    return 0;   /* pretend the reply went out; touch no descriptor */
}

time_t
odhcpd_time(void)
{
    return (time_t)1700000000;   /* a fixed, deterministic clock */
}

int
odhcpd_urandom(void *data, size_t len)
{
    memset(data, 0, len);        /* deterministic, not random */
    return (int)len;
}

struct interface *
odhcpd_get_interface_by_index(int ifindex)
{
    (void)ifindex;
    return NULL;                 /* relay target lookup: none */
}

/* The QSDK patches 0003/0004 drop the const from the first parameter; match
 * the patched prototype exactly (int, non-const struct interface *). */
int
odhcpd_get_interface_dns_addr(struct interface *iface,
                              struct in6_addr *addr)
{
    (void)iface; (void)addr;
    return -1;
}

int
odhcpd_get_mac(const struct interface *iface, uint8_t mac[6])
{
    (void)iface;
    memset(mac, 0, 6);
    return 0;
}

ssize_t
netlink_get_interface_addrs(const int ifindex, bool v6,
                            struct odhcpd_ipaddr **addrs)
{
    (void)ifindex; (void)v6;
    *addrs = NULL;
    return 0;
}

ssize_t
dhcpv6_ia_handle_IAs(uint8_t *buf, size_t buflen, struct interface *iface,
                     const struct sockaddr_in6 *addr, const void *data,
                     const uint8_t *end)
{
    (void)buf; (void)buflen; (void)iface; (void)addr; (void)data; (void)end;
    return 0;   /* the lease/IA path lives in dhcpv6-ia.c; not isolated */
}

#ifdef DHCPV4_SUPPORT
void
dhcpv4_handle_msg(void *addr, void *data, size_t len, struct interface *iface,
                  void *dest_addr, send_reply_cb_t send_reply, void *opaque)
{
    (void)addr; (void)data; (void)len; (void)iface; (void)dest_addr;
    (void)send_reply; (void)opaque;
}
#endif

void
ipv6_pxe_serve_boot_url(uint16_t arch, struct iovec *iov)
{
    (void)arch; (void)iov;
}

/*
 * handle_dhcpv6 references both the server and the relay branch, so the
 * relay path (relay_client_request) is linked even though a server-mode
 * interface never runs it. relay_client_request walks the daemon's global
 * interface tree; define it here, empty, to satisfy the link. It is never
 * iterated in this harness because the fake interface is MODE_SERVER, so
 * the relay path is unreachable (decision D10: the isolated surface is the
 * server request parse; true relay forwarding needs the live daemon).
 */
struct avl_tree interfaces;

/* ---- a fake server interface for the handler ---- */

/* A unicast link address the handler reads as the datagram destination. */
static struct in6_addr odhcpd_harness_dest = {
    { { 0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } }
};

/* The datagram source address. */
static struct sockaddr_in6 odhcpd_harness_src;

/*
 * Return a zero-initialised interface in DHCPv6 server mode. The DHCPv6
 * event fd is -1 so odhcpd_send (stubbed) is never handed a real socket.
 */
static struct interface *
odhcpd_harness_iface(void)
{
    static struct interface iface;

    memset(&iface, 0, sizeof(iface));
    iface.name = "odhcpd-ts0";
    iface.ifname = (char *)"odhcpd-ts0";
    iface.dhcpv6 = MODE_SERVER;
#ifdef DHCPV4_SUPPORT
    iface.dhcpv4 = MODE_DISABLED;
#endif
    iface.dhcpv6_event.uloop.fd = -1;

    memset(&odhcpd_harness_src, 0, sizeof(odhcpd_harness_src));
    odhcpd_harness_src.sin6_family = AF_INET6;
    odhcpd_harness_src.sin6_port = htons(546);
    odhcpd_harness_src.sin6_addr = in6addr_any;

    return &iface;
}

#endif /* !__ODHCPD_HARNESS_H__ */
