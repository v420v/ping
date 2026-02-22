#include <arpa/inet.h>
#include <errno.h>
#include <linux/rtnetlink.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <net/ethernet.h>
#include <linux/if_packet.h>

#define ARP_TABLE_SIZE 64
#define ARP_RECEIVE_TIMEOUT 10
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

void arp_add(arp_table *t, uint32_t ip, uint8_t mac[6]) {
    for (int i = 0; i < ARP_TABLE_SIZE; i++) {
        if (!t->entries[i].valid) {
            t->entries[i].ip = ip;
            memcpy(t->entries[i].mac, mac, 6);
            t->entries[i].created_at = time(NULL);
            t->entries[i].valid = 1;
            return;
        }
    }
}

static int arp_lookup(arp_table *t, uint32_t ip, uint8_t mac[6]) {
    for (int i = 0; i < ARP_TABLE_SIZE; i++) {
        if (t->entries[i].valid && t->entries[i].ip == ip) {
            memcpy(mac, t->entries[i].mac, 6);
            return 1;
        }
    }
    return 0;
}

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

#define ETHERNET_HEADER_SIZE 14
#define ARP_HEADER_SIZE 28
#define ARP_REQUEST_BUFFER_SIZE (ETHERNET_HEADER_SIZE + ARP_HEADER_SIZE)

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

#define ARP_RECEIVE_BUFFER_SIZE 1500 // Maximum Ethernet frame size (MTU Maximum Transmission Unit)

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
        if (len < (ETHERNET_HEADER_SIZE + ARP_HEADER_SIZE))
            continue;

        struct ether_header *eth = (struct ether_header *)buf;
        if (ntohs(eth->ether_type) != ETH_P_ARP)
            continue;

        struct arp_packet *arp = (struct arp_packet *)(buf + ETHERNET_HEADER_SIZE);

        if (ntohs(arp->oper) != 2)
            continue;

        if (arp->spa != target_ip)
            continue;

        arp_add(table, arp->spa, arp->sha);

        struct in_addr ip = {};
        ip.s_addr = arp->spa;

        log_with_timestamp("ARP reply from %s MAC=%02x:%02x:%02x:%02x:%02x:%02x", inet_ntoa(ip), arp->sha[0], arp->sha[1], arp->sha[2], arp->sha[3], arp->sha[4], arp->sha[5]);

        break;
    }
    return 0;
}

int main() {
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

    return 0;
}
