/*
 * xfrm_sa.c - establish the IPsec/ESP UDP-encapsulated SA required by the
 * DirtyFrag page-cache write primitive.
 *
 * The Java API path is:
 *   IpSecManager.openUdpEncapsulationSocket()  -> udp encap socket + port
 *   IpSecManager.allocateSecurityParameterIndex(loopback) -> spi
 *   IpSecTransform.Builder().setEncryption(...).setIpv4Encapsulation(...)
 *       .buildTransportModeTransform(loopback, spiObj);
 *
 * Here the same kernel state is built with raw netlink NETLINK_XFRM:
 *   XFRM_MSG_NEWSA     transport-mode ESP, AES-CBC, UDP-encap (ESPINUDP)
 *   XFRM_MSG_NEWPOLICY outbound SPD rule selecting loopback->loopback
 * The encap socket is a UDP socket with UDP_ENCAP_ESPINUDP set; its bound
 * port is the "encap port" passed to the DirtyFrag native binary.
 *
 * Structs and constants come from linux/xfrm.h and linux/udp.h in the NDK.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/xfrm.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "xfrm_sa.h"

#ifndef UDP_ENCAP
#define UDP_ENCAP 100
#endif
#ifndef UDP_ENCAP_ESPINUDP
#define UDP_ENCAP_ESPINUDP 2
#endif

static int xfrm_nl_open(void)
{
    struct sockaddr_nl sa;
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_XFRM);
    if (fd < 0) { perror("socket(NETLINK_XFRM)"); return -1; }
    memset(&sa, 0, sizeof(sa));
    sa.nl_family = AF_NETLINK;
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        perror("bind(netlink)"); close(fd); return -1;
    }
    return fd;
}

static int nl_talk(int fd, void *buf, size_t len)
{
    struct sockaddr_nl dst;
    struct nlmsghdr *nh;
    ssize_t n;
    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;
    n = sendto(fd, buf, len, 0, (struct sockaddr *)&dst, sizeof(dst));
    if (n != (ssize_t)len) { perror("sendto(netlink)"); return -1; }
    n = recv(fd, buf, 65536, 0);
    if (n <= 0) { perror("recv(netlink)"); return -1; }
    {
        unsigned int rem = (unsigned int)n;
        for (nh = (struct nlmsghdr *)buf; NLMSG_OK(nh, rem);
             nh = NLMSG_NEXT(nh, rem)) {
            if (nh->nlmsg_type == NLMSG_ERROR) {
                struct nlmsgerr *e = (struct nlmsgerr *)NLMSG_DATA(nh);
                if (e->error != 0) {
                    fprintf(stderr, "netlink error: %s\n", strerror(-e->error));
                    return -1;
                }
            }
        }
    }
    return 0;
}

/* Add a transport-mode ESP SA for 127.0.0.1 with AES-CBC + UDP encap. */
static int add_sa(int fd, const struct sa_params *p)
{
    union {
        char buf[4096];
        struct nlmsghdr nh;
    } u;
    struct nlmsghdr *nh = &u.nh;
    struct xfrm_usersa_info *sinfo;
    struct xfrm_algo *alg;
    struct xfrm_encap_tmpl *encap;
    struct rtattr *rta;
    uint32_t reqid = 0;
    struct in_addr loop;

    memset(&u, 0, sizeof(u));
    nh->nlmsg_len = NLMSG_LENGTH(sizeof(*sinfo));
    nh->nlmsg_type = XFRM_MSG_NEWSA;
    nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK;
    nh->nlmsg_seq = 1;

    sinfo = NLMSG_DATA(nh);
    loop.s_addr = htonl(INADDR_LOOPBACK);
    memcpy(&sinfo->saddr, &loop, sizeof(loop));   /* AF_INET: 4 bytes */
    memcpy(&sinfo->id.daddr, &loop, sizeof(loop));/* destination lives in xfrm_id */
    sinfo->id.spi = p->spi;                        /* xfrm_id.spi is network order */
    sinfo->id.proto = IPPROTO_ESP;
    sinfo->family = AF_INET;
    sinfo->mode = XFRM_MODE_TRANSPORT;
    sinfo->reqid = reqid;
    sinfo->family = AF_INET;
    sinfo->lft.soft_byte_limit = XFRM_INF;
    sinfo->lft.hard_byte_limit = XFRM_INF;
    sinfo->lft.soft_packet_limit = XFRM_INF;
    sinfo->lft.hard_packet_limit = XFRM_INF;

    rta = (struct rtattr *)((char *)sinfo + NLMSG_ALIGN(sizeof(*sinfo)));
    alg = (struct xfrm_algo *)RTA_DATA(rta);
    rta->rta_type = XFRMA_ALG_CRYPT;
    rta->rta_len = RTA_LENGTH(sizeof(*alg) + 32);
    strcpy(alg->alg_name, "cbc(aes)");
    alg->alg_key_len = 256;   /* bits */
    memcpy(alg->alg_key, p->key, 32);
    nh->nlmsg_len = NLMSG_ALIGN(nh->nlmsg_len) + RTA_ALIGN(rta->rta_len);

    rta = (struct rtattr *)((char *)nh + NLMSG_ALIGN(nh->nlmsg_len));
    encap = (struct xfrm_encap_tmpl *)RTA_DATA(rta);
    rta->rta_type = XFRMA_ENCAP;
    rta->rta_len = RTA_LENGTH(sizeof(*encap));
    encap->encap_type = UDP_ENCAP_ESPINUDP;
    encap->encap_sport = htons((uint16_t)p->encap_port);
    encap->encap_dport = htons((uint16_t)p->encap_port);
    memset(&encap->encap_oa, 0, sizeof(encap->encap_oa));
    nh->nlmsg_len = NLMSG_ALIGN(nh->nlmsg_len) + RTA_ALIGN(rta->rta_len);

    return nl_talk(fd, &u, nh->nlmsg_len);
}

/* Add an SPD policy so outbound loopback UDP to encap_port uses our SA. */
static int add_policy(int fd, const struct sa_params *p)
{
    union {
        char buf[4096];
        struct nlmsghdr nh;
    } u;
    struct nlmsghdr *nh = &u.nh;
    struct xfrm_userpolicy_info *pol;
    struct xfrm_user_tmpl *tmpl;
    struct rtattr *rta;
    struct in_addr loop;
    uint32_t reqid = 1;

    memset(&u, 0, sizeof(u));
    nh->nlmsg_len = NLMSG_LENGTH(sizeof(*pol));
    nh->nlmsg_type = XFRM_MSG_NEWPOLICY;
    nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK;
    nh->nlmsg_seq = 2;

    pol = NLMSG_DATA(nh);
    loop.s_addr = htonl(INADDR_LOOPBACK);
    memcpy(&pol->sel.saddr, &loop, sizeof(loop));
    memcpy(&pol->sel.daddr, &loop, sizeof(loop));
    pol->sel.family = AF_INET;
    pol->sel.prefixlen_s = 32;
    pol->sel.prefixlen_d = 32;
    pol->dir = XFRM_POLICY_OUT;
    pol->action = XFRM_POLICY_ALLOW;
    pol->lft.soft_byte_limit = XFRM_INF;
    pol->lft.hard_byte_limit = XFRM_INF;
    pol->lft.soft_packet_limit = XFRM_INF;
    pol->lft.hard_packet_limit = XFRM_INF;
    pol->share = XFRM_SHARE_ANY;

    rta = (struct rtattr *)((char *)pol + NLMSG_ALIGN(sizeof(*pol)));
    rta->rta_type = XFRMA_TMPL;
    tmpl = (struct xfrm_user_tmpl *)RTA_DATA(rta);
    tmpl->id.spi = p->spi;
    tmpl->id.proto = IPPROTO_ESP;
    memcpy(&tmpl->id.daddr, &loop, sizeof(loop));
    tmpl->family = AF_INET;
    tmpl->mode = XFRM_MODE_TRANSPORT;
    tmpl->reqid = reqid;
    tmpl->optional = 0;
    tmpl->aalgos = tmpl->ealgos = tmpl->calgos = ~0U;
    rta->rta_len = RTA_LENGTH(sizeof(*tmpl));
    nh->nlmsg_len = NLMSG_ALIGN(nh->nlmsg_len) + RTA_ALIGN(rta->rta_len);

    return nl_talk(fd, &u, nh->nlmsg_len);
}

/* Open a UDP socket with UDP_ENCAP_ESPINUDP; returns fd, port via *port. */
static int open_encap_socket(int *port)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in sin;
    socklen_t sl = sizeof(sin);
    int one = UDP_ENCAP_ESPINUDP;
    if (fd < 0) { perror("socket(udp)"); return -1; }
    if (setsockopt(fd, SOL_UDP, UDP_ENCAP, &one, sizeof(one)) < 0) {
        perror("setsockopt(UDP_ENCAP)"); close(fd); return -1;
    }
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&sin, sizeof(sin)) < 0) {
        perror("bind(udp encap)"); close(fd); return -1;
    }
    if (getsockname(fd, (struct sockaddr *)&sin, &sl) < 0) {
        perror("getsockname"); close(fd); return -1;
    }
    *port = ntohs(sin.sin_port);
    return fd;
}

int xfrm_sa_setup(struct sa_params *p)
{
    int nl;
    if (!p->spi) p->spi = (uint32_t)(getpid() * 2654435761u) | 0x1000;
    p->encap_fd = open_encap_socket(&p->encap_port);
    if (p->encap_fd < 0) return -1;

    nl = xfrm_nl_open();
    if (nl < 0) { close(p->encap_fd); return -1; }
    if (add_sa(nl, p) < 0) {
        fprintf(stderr, "xfrm: add_sa failed (errno=%d)\n", errno);
        close(nl); close(p->encap_fd); return -1;
    }
    if (add_policy(nl, p) < 0)
        fprintf(stderr, "xfrm: add_policy failed (non-fatal, errno=%d)\n", errno);
    close(nl);
    return 0;
}

void xfrm_sa_teardown(struct sa_params *p)
{
    if (p->encap_fd >= 0) close(p->encap_fd);
    /* The SA/policy persist in the kernel until reboot; harmless here. */
}
