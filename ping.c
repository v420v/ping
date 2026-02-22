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

#define NETLINK_RT_RESPONSE_BUFFER_SIZE 8192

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
        log_with_timestamp("send error: %s", strerror(errno));
        close(sock);
        return -1;
    }

    int len = 0;
    while ((len = recv(sock, buffer, NETLINK_RT_RESPONSE_BUFFER_SIZE, 0)) > 0) {
        for (nlh = (struct nlmsghdr *)buffer; NLMSG_OK(nlh, len); nlh = NLMSG_NEXT(nlh, len)) {

            if (nlh->nlmsg_type == NLMSG_DONE) {
                log_with_timestamp("NLMSG_DONE");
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
                        log_with_timestamp("if_indextoname error: %s", strerror(errno));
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
    return -1;
}

int main() {
    // get default route (gateway + interface)
    struct in_addr gw = {};
    char iface[IFNAMSIZ] = {0};

    if (get_default_route(&gw, iface, sizeof(iface)) != 0) {
        fprintf(stderr, "Failed to get default route (gateway + interface)\n");
        return 1;
    }
    log_with_timestamp("default gateway: %s (via %s)", inet_ntoa(gw), iface);
}
