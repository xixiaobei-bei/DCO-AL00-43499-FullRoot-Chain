#ifndef XFRM_SA_H
#define XFRM_SA_H

#include <stdint.h>
#include <netinet/in.h>

struct sa_params {
    uint32_t spi;        /* host order; stored network-order in SA id */
    uint8_t  key[32];    /* AES-256 key */
    int      encap_port; /* UDP encapsulation bound port (filled by setup) */
    int      sender_port;/* source UDP port the exploit sends from */
    int      encap_fd;   /* UDP_ENCAP socket fd */
};

int  xfrm_sa_setup(struct sa_params *p);
void xfrm_sa_teardown(struct sa_params *p);

#endif
