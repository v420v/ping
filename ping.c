#include <arpa/inet.h>
#include <errno.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <signal.h>
#include <stdarg.h>
#include <time.h>
#include <unistd.h>
#include <linux/if_packet.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>

#define ARP_TABLE_SIZE 64
#define ARP_RECEIVE_TIMEOUT 10
#define ARP_ENTRY_AGING_SEC   120
#define ARP_ENTRY_TIMEOUT_SEC 300
#define NETLINK_RT_RESPONSE_BUFFER_SIZE 8192

struct arp_packet {
    uint16_t htype;
    uint16_t ptype;
    uint8_t hlen;
    uint8_t plen;
    uint16_t oper;
    uint8_t sha[6];
    uint32_t spa;
    uint8_t tha[6];
    uint32_t tpa;
} __attribute__((packed));

typedef struct {
    uint32_t ip;
    uint8_t mac[6];
    time_t created_at;
    int valid;
} arp_entry;

typedef struct {
    arp_entry entries[ARP_TABLE_SIZE];
} arp_table;

struct ip_header {
    uint8_t  ihl_v;   /* version 4, ihl 5 -> 0x45 */
    uint8_t  tos;
    uint16_t tot_len;
    uint16_t id;
    uint16_t frag_off;
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t check;
    uint32_t saddr;
    uint32_t daddr;
} __attribute__((packed));

struct icmp_echo {
    uint8_t  type;    /* 8=request, 0=reply */
    uint8_t  code;
    uint16_t check;
    uint16_t id;
    uint16_t seq;
} __attribute__((packed));

#define ICMP_ECHO_REQUEST  8
#define ICMP_ECHO_REPLY    0

#define ETHERNET_HEADER_SIZE 14
#define ARP_HEADER_SIZE 28
#define ARP_REQUEST_BUFFER_SIZE (ETHERNET_HEADER_SIZE + ARP_HEADER_SIZE)

#define ARP_RECEIVE_BUFFER_SIZE 1500 // Maximum Ethernet frame size (MTU Maximum Transmission Unit)

#define ICMP_ECHO_PAYLOAD_LEN 0
#define ICMP_PKT_LEN          (8 + ICMP_ECHO_PAYLOAD_LEN)
#define IP_HDR_LEN            20
#define ETH_HDR_LEN           14

#define ICMP_ECHO_RECV_TIMEOUT_SEC 1

#define ICMP_RECEIVE_BUFFER_SIZE 1500 // Maximum Ethernet frame size (MTU Maximum Transmission Unit)

static void log_with_timestamp(const char *fmt, ...) {
    time_t now = time(NULL);
    struct tm *t = localtime(&now);
    char ts[32];
    strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", t);
    printf("[%s] ", ts);
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
}

void arp_add(arp_table *t, uint32_t ip, uint8_t mac[6]) {
    time_t now = time(NULL);

    for (int i = 0; i < ARP_TABLE_SIZE; i++) {
        if (!t->entries[i].valid) {
            continue;
        }
        if (t->entries[i].ip != ip) {
            continue;
        }
        if (memcmp(t->entries[i].mac, mac, 6) != 0) {
            log_with_timestamp("ARP conflict: %s MAC changed to %02x:%02x:%02x:%02x:%02x:%02x",
                inet_ntoa((struct in_addr){ .s_addr = ip }),
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
        }
        memcpy(t->entries[i].mac, mac, 6);
        t->entries[i].created_at = now;
        return;
    }

    for (int i = 0; i < ARP_TABLE_SIZE; i++) {
        if (!t->entries[i].valid) {
            t->entries[i].ip = ip;
            memcpy(t->entries[i].mac, mac, 6);
            t->entries[i].created_at = now;
            t->entries[i].valid = 1;
            return;
        }
    }
}

static int arp_lookup(arp_table *t, uint32_t ip, uint8_t mac[6]) {
    time_t now = time(NULL);

    for (int i = 0; i < ARP_TABLE_SIZE; i++) {
        if (!t->entries[i].valid || t->entries[i].ip != ip)
            continue;

        time_t age = now - t->entries[i].created_at;

        if (age > ARP_ENTRY_TIMEOUT_SEC) {
            t->entries[i].valid = 0;
            return 0;
        }
        if (age > ARP_ENTRY_AGING_SEC) {
            t->entries[i].valid = 0;
            return 0;
        }

        memcpy(mac, t->entries[i].mac, 6);
        return 1;
    }
    return 0;
}

/**
 * Retrieves the gateway and output interface name from the default route.
 * The kernel determines "destination IP → route → output IF" based on the
 * routing table, so the interface name is obtained from RTA_OIF of the default
 * route. Returns: 0 = success, -1 = failure
 */
int get_default_route(struct in_addr *gw_out, char *iface_out, size_t iface_len) {
    if (!gw_out || !iface_out || iface_len < IFNAMSIZ)
        return -1;

    int sock = socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE);
    if (sock < 0) {
        log_with_timestamp("socket error: %s", strerror(errno));
        return -1;
    }

    char buffer[NETLINK_RT_RESPONSE_BUFFER_SIZE] = {0};
    struct nlmsghdr *nlh = (struct nlmsghdr *)buffer;
    struct rtmsg *rtm = (struct rtmsg *)NLMSG_DATA(nlh);

    nlh->nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg));
    nlh->nlmsg_type = RTM_GETROUTE;
    nlh->nlmsg_flags = NLM_F_DUMP | NLM_F_REQUEST;
    nlh->nlmsg_seq = 1;
    nlh->nlmsg_pid = getpid();

    rtm->rtm_family = AF_INET;

    if (send(sock, nlh, nlh->nlmsg_len, 0) < 0) {
        perror("send");
        close(sock);
        return -1;
    }

    int len = 0;
    while ((len = recv(sock, buffer, NETLINK_RT_RESPONSE_BUFFER_SIZE, 0)) > 0) {
        for (nlh = (struct nlmsghdr *)buffer; NLMSG_OK(nlh, len); nlh = NLMSG_NEXT(nlh, len)) {
            if (nlh->nlmsg_type == NLMSG_DONE) {
                perror("NLMSG_DONE");
                close(sock);
                return -1;
            }

            if (nlh->nlmsg_type == RTM_NEWROUTE) {
                rtm = (struct rtmsg *)NLMSG_DATA(nlh);

                if (rtm->rtm_family != AF_INET || rtm->rtm_table != RT_TABLE_MAIN)
                    continue;

                struct rtattr *attr = (struct rtattr *)RTM_RTA(rtm);
                int attrlen = RTM_PAYLOAD(nlh);

                uint32_t dst = 0;
                uint32_t gateway = 0;
                uint32_t oif = 0; /* output interface index (RTA_OIF) */

                for (; RTA_OK(attr, attrlen); attr = RTA_NEXT(attr, attrlen)) {
                    if (attr->rta_type == RTA_DST)
                        dst = *(uint32_t *)RTA_DATA(attr);
                    if (attr->rta_type == RTA_GATEWAY)
                        gateway = *(uint32_t *)RTA_DATA(attr);
                    if (attr->rta_type == RTA_OIF)
                        oif = *(uint32_t *)RTA_DATA(attr);
                }

                /* default route (dst == 0) and output interface is known */
                if (dst == 0 && oif != 0) {
                    if (!if_indextoname(oif, iface_out)) {
                        perror("if_indextoname");
                        close(sock);
                        return -1;
                    }
                    gw_out->s_addr = gateway;
                    close(sock);
                    return 0;
                }
            }
        }
    }

    close(sock);
    perror("Failed to get default route (gateway + interface)");
    return -1;
}

int get_mac(int sock, const char *ifname, uint8_t mac[6]) {
    struct ifreq ifr = {0};
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);

    if (ioctl(sock, SIOCGIFHWADDR, &ifr) < 0) {
        perror("ioctl mac");
        return -1;
    }

    memcpy(mac, ifr.ifr_hwaddr.sa_data, 6);
    return 0;
}

uint32_t get_ip(int sock, const char *ifname) {
    struct ifreq ifr = {0};
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);

    if (ioctl(sock, SIOCGIFADDR, &ifr) < 0) {
        perror("ioctl ip");
        return 0;
    }

    struct sockaddr_in *ipaddr = (struct sockaddr_in *)&ifr.ifr_addr;
    return ipaddr->sin_addr.s_addr;
}

// checksum calculation for IP/ICMP
static uint16_t in_cksum(const void *buf, size_t len) {
    const uint16_t *p = (const uint16_t *)buf;
    uint32_t sum = 0;
    while (len > 1) {
        sum += *p++;
        len -= 2;
    }
    if (len)
        sum += *(const uint8_t *)p;
    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint16_t)~sum;
}

int send_arp_request(int sock, const char *ifname, uint8_t src_mac[6], uint32_t src_ip, uint32_t target_ip) {
    uint8_t buffer[ARP_REQUEST_BUFFER_SIZE] = {0};

    struct ether_header *eth = (struct ether_header *)buffer;
    struct arp_packet *arp = (struct arp_packet *)(buffer + ETHERNET_HEADER_SIZE);

    memset(eth->ether_dhost, 0xff, 6);
    memcpy(eth->ether_shost, src_mac, 6);
    eth->ether_type = htons(ETH_P_ARP);

    arp->htype = htons(1);
    arp->ptype = htons(ETH_P_IP);
    arp->hlen = 6;
    arp->plen = 4;
    arp->oper = htons(1);

    memcpy(arp->sha, src_mac, 6);
    arp->spa = src_ip;
    memset(arp->tha, 0x00, 6);
    arp->tpa = target_ip;

    struct sockaddr_ll addr = {0};
    addr.sll_ifindex = if_nametoindex(ifname);
    addr.sll_halen = ETH_ALEN;
    memset(addr.sll_addr, 0xff, 6);

    if (sendto(sock, buffer, sizeof(buffer), 0, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("sendto");
        return -1;
    }

    log_with_timestamp("ARP request sent");
    return 0;
}

int receive_arp(int sock, arp_table *table, uint32_t target_ip) {
    uint8_t buf[ARP_RECEIVE_BUFFER_SIZE] = {0};

    struct timeval tv = {.tv_sec = ARP_RECEIVE_TIMEOUT, .tv_usec = 0};
    if (setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0) {
        perror("setsockopt SO_RCVTIMEO");
    }

    while (1) {
        int len = recv(sock, buf, ARP_RECEIVE_BUFFER_SIZE, 0);
        if (len < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                log_with_timestamp("ARP reply timeout (no response for %d sec)", ARP_RECEIVE_TIMEOUT);
                return -1;
            }
            perror("recv");
            return -1;
        }
        if (len < (ETHERNET_HEADER_SIZE + ARP_HEADER_SIZE)) {
            continue;
        }

        struct ether_header *eth = (struct ether_header *)buf;
        if (ntohs(eth->ether_type) != ETH_P_ARP) {
            continue;
        }

        struct arp_packet *arp = (struct arp_packet *)(buf + ETHERNET_HEADER_SIZE);

        if (ntohs(arp->oper) != 2) {
            continue;
        }

        if (arp->spa != target_ip) {
            continue;
        }

        arp_add(table, arp->spa, arp->sha);

        struct in_addr ip = {};
        ip.s_addr = arp->spa;

        log_with_timestamp("ARP reply from %s MAC=%02x:%02x:%02x:%02x:%02x:%02x", inet_ntoa(ip), arp->sha[0], arp->sha[1], arp->sha[2], arp->sha[3], arp->sha[4], arp->sha[5]);

        break;
    }
    return 0;
}

static volatile sig_atomic_t ping_running = 1;

static void on_sigint(int sig) {
    (void)sig;
    ping_running = 0;
}

// send ICMP echo request to gateway IP
static int send_icmp_echo_to_ip(int sock, const char *ifname, const uint8_t src_mac[6], const uint8_t dst_mac[6], uint32_t src_ip, uint32_t dst_ip, uint16_t seq) {
    uint8_t frame[ETHER_HDR_LEN + IP_HDR_LEN + ICMP_PKT_LEN];
    struct ether_header *eth = (struct ether_header *)frame;
    struct ip_header *ip = (struct ip_header *)(frame + ETHER_HDR_LEN);
    struct icmp_echo *icmp = (struct icmp_echo *)(frame + ETHER_HDR_LEN + IP_HDR_LEN);

    memset(frame, 0, sizeof(frame));

    memcpy(eth->ether_dhost, dst_mac, 6);
    memcpy(eth->ether_shost, src_mac, 6);
    eth->ether_type = htons(ETH_P_IP);

    ip->ihl_v = 0x45;
    ip->tos = 0;
    ip->tot_len = htons(IP_HDR_LEN + ICMP_PKT_LEN);
    ip->id = htons(1);
    ip->frag_off = 0;
    ip->ttl = 64;
    ip->protocol = IPPROTO_ICMP;
    ip->check = 0;
    ip->saddr = src_ip;
    ip->daddr = dst_ip;
    ip->check = in_cksum(ip, IP_HDR_LEN);

    icmp->type = ICMP_ECHO_REQUEST;
    icmp->code = 0;
    icmp->check = 0;
    icmp->id = htons(1);
    icmp->seq = htons(seq);
    icmp->check = in_cksum(icmp, ICMP_PKT_LEN);

    struct sockaddr_ll addr = {0};
    addr.sll_family = AF_PACKET;
    addr.sll_ifindex = if_nametoindex(ifname);
    addr.sll_halen = ETH_ALEN;
    memcpy(addr.sll_addr, dst_mac, 6);

    if (sendto(sock, frame, sizeof(frame), 0, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("sendto(ICMP)");
        return -1;
    }
    return 0;
}

// receive ICMP echo reply from target IP
// return: 1=success, 0=timeout, -1=error
static int recv_icmp_echo_reply(int sock, uint32_t my_ip, int timeout_sec, uint16_t *out_seq, uint8_t *out_ttl) {
    uint8_t buf[ICMP_RECEIVE_BUFFER_SIZE] = {0};
    struct timeval tv = {
        .tv_sec = timeout_sec,
        .tv_usec = 0
    };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    while (1) {
        ssize_t len = recv(sock, buf, ICMP_RECEIVE_BUFFER_SIZE, 0);
        if (len < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return 0;
            }
            perror("recv(ICMP)");
            return -1;
        }
        if ((size_t)len < ETH_HDR_LEN + IP_HDR_LEN + 8) {
            continue;
        }
        struct ip_header *ip = (struct ip_header *)(buf + ETH_HDR_LEN);
        if (ip->protocol != IPPROTO_ICMP) {
            continue;
        }
        if (ip->daddr != my_ip) {
            continue;
        }
        struct icmp_echo *icmp = (struct icmp_echo *)(buf + ETH_HDR_LEN + IP_HDR_LEN);
        if (icmp->type != ICMP_ECHO_REPLY || icmp->code != 0) {
            continue;
        }

        if (out_seq) {
            *out_seq = ntohs(icmp->seq);
        }
        if (out_ttl) {
            *out_ttl = ip->ttl;
        }
        return 1;
    }
}

int main(int argc, char **argv) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <target_ip>\n", argv[0]);
        return 1;
    }

    // get default route (gateway + interface)
    struct in_addr gw = {};
    char iface[IFNAMSIZ] = {0};

    if (get_default_route(&gw, iface, sizeof(iface)) != 0) {
        perror("Failed to get default route (gateway + interface)");
        return 1;
    }
    log_with_timestamp("Default gateway: %s (via %s)", inet_ntoa(gw), iface);

    // send ARP request to gateway IP
    arp_table table = {0};
    int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ARP));
    if (sock < 0) {
        perror("socket");
        return 1;
    }

    uint8_t mac[6] = {0};
    if (get_mac(sock, iface, mac) != 0) {
        close(sock);
        return 1;
    }
    log_with_timestamp("My MAC: %02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

    uint32_t my_ip = get_ip(sock, iface);
    if (my_ip == 0) {
        close(sock);
        return 1;
    }

    uint32_t target_ip = gw.s_addr;

    struct in_addr ip = {};
    ip.s_addr = my_ip;
    log_with_timestamp("My IP: %s", inet_ntoa(ip));

    if (send_arp_request(sock, iface, mac, my_ip, target_ip) != 0) {
        close(sock);
        return 1;
    }
    if (receive_arp(sock, &table, target_ip) != 0) {
        close(sock);
        return 1;
    }

    uint8_t gw_mac[6] = {0};
    if (!arp_lookup(&table, target_ip, gw_mac)) {
        fprintf(stderr, "Gateway MAC not in ARP table after initial ARP\n");
        close(sock);
        return 1;
    }

    int pkt_sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_IP));
    if (pkt_sock < 0) {
        perror("socket(ETH_P_IP)");
        close(sock);
        return 1;
    }

    uint32_t dst_ip = inet_addr(argv[1]);
    if (dst_ip == INADDR_NONE) {
        fprintf(stderr, "Invalid target IP: %s\n", argv[1]);
        close(sock);
        return 1;
    }

    struct in_addr dst_ina;
    dst_ina.s_addr = dst_ip;
    const char *dst_str = inet_ntoa(dst_ina);

    log_with_timestamp("PING %s: 1 sec interval, Ctrl+C to stop", dst_str);

    ping_running = 1;
    signal(SIGINT, on_sigint);

    unsigned int n_sent = 0, n_received = 0;
    uint16_t seq = 1;

    while (ping_running) {
        struct timeval t0, t1;
        gettimeofday(&t0, NULL);

        if (!arp_lookup(&table, target_ip, gw_mac)) {
            log_with_timestamp("Re-ARP for gateway (stale or missing)");
            if (send_arp_request(sock, iface, mac, my_ip, target_ip) != 0) {
                perror("send_arp_request(re-ARP)");
                break;
            }
            if (receive_arp(sock, &table, target_ip) != 0) {
                log_with_timestamp("Re-ARP timeout for gateway, skipping seq %u", (unsigned)seq);
                seq++;
                goto wait_one_sec;
            }
            if (!arp_lookup(&table, target_ip, gw_mac)) {
                log_with_timestamp("Gateway MAC not in table after re-ARP");
                break;
            }
        }

        if (send_icmp_echo_to_ip(pkt_sock, iface, mac, gw_mac, my_ip, dst_ip, seq) != 0) {
            fprintf(stderr, "send error\n");
            break;
        }
        n_sent++;

        uint16_t rseq = 0;
        uint8_t ttl = 0;
        int ret = recv_icmp_echo_reply(pkt_sock, my_ip, ICMP_ECHO_RECV_TIMEOUT_SEC, &rseq, &ttl);
        gettimeofday(&t1, NULL);

        double rtt_ms = (t1.tv_sec - t0.tv_sec) * 1000.0 + (t1.tv_usec - t0.tv_usec) / 1000.0;

        if (ret == 1) {
            n_received++;
            log_with_timestamp("64 bytes from %s: seq=%u ttl=%u time=%.1f ms", dst_str, (unsigned)rseq, (unsigned)ttl, rtt_ms);
        } else if (ret == 0) {
            log_with_timestamp("Request timeout for seq %u", (unsigned)seq);
        }

wait_one_sec:
        while (ping_running) {
            struct timeval t2;
            gettimeofday(&t2, NULL);
            double elapsed = (t2.tv_sec - t0.tv_sec) + (t2.tv_usec - t0.tv_usec) / 1000000.0;
            if (elapsed >= 1.0) {
                break;
            }
            double remain_sec = 1.0 - elapsed;
            if (remain_sec > 0.2) {
                remain_sec = 0.2;
            }
            long nsec = (long)(remain_sec * 1e9);
            if (nsec > 999999999L) {
                nsec = 999999999L;
            }
            struct timespec ts = {.tv_sec = 0, .tv_nsec = nsec};
            nanosleep(&ts, NULL);
        }
        seq++;
    }

    close(pkt_sock);

    // packet loss statistics
    printf("\n--- %s ping statistics ---\n", dst_str);
    printf("%u packets transmitted, %u received, ", n_sent, n_received);
    if (n_sent == 0)
        printf("0%% packet loss\n");
    else
        printf("%.0f%% packet loss\n", (n_sent - n_received) * 100.0 / n_sent);

    close(sock);

    return 0;
}
