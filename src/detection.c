/*
 * detection.c  -  Person 2 "Brain"
 *
 * Job: look at all the packets and find attacks.
 *
 * Idea: for every computer (every source IP), we count:
 *   - how many DIFFERENT destination ports it touched  -> port scan
 *   - how many TCP packets with the SYN flag it sent   -> SYN flood
 *   - how many UDP packets it sent                     -> UDP flood
 * If a count is bigger than its limit (see netguard.h), we raise an alert.
 */
#include <stdio.h>
#include <string.h>
#include "../include/netguard.h"

/* One box per possible port (0 to 65535). 1 = "we already saw this port".
   It is 'static' so it lives outside the function (it is a bit big). */
static unsigned char seen_port[65536];

/* Small helper: adds one alert to the list. */
static void raise_alert(AlertList *alerts, const char *type, const char *ip, int count)
{
    Alert a;
    strcpy(a.type, type);
    strcpy(a.src_ip, ip);
    a.count = count;
    alert_list_add(alerts, a);
}

int detect_attacks(const PacketList *packets, AlertList *alerts)
{
    alert_list_clear(alerts);            /* start from zero each time */

    for (int i = 0; i < packets->count; i++) {
        const char *ip = packets->items[i].src_ip;

        /* Did we already check this IP earlier in the list? If yes, skip it. */
        int already_checked = 0;
        for (int j = 0; j < i; j++) {
            if (strcmp(packets->items[j].src_ip, ip) == 0) {
                already_checked = 1;
                break;
            }
        }
        if (already_checked) {
            continue;
        }

        /* Count everything this IP did. */
        int different_ports = 0;
        int syn_count = 0;
        int udp_count = 0;
        memset(seen_port, 0, sizeof(seen_port));   /* forget the ports of the last IP */

        for (int k = 0; k < packets->count; k++) {
            const Packet *p = &packets->items[k];
            if (strcmp(p->src_ip, ip) != 0) {
                continue;                          /* not our IP */
            }

            /* new port we have never seen for this IP? */
            if (p->dst_port >= 0 && p->dst_port <= 65535 && !seen_port[p->dst_port]) {
                seen_port[p->dst_port] = 1;
                different_ports++;
            }
            if (strcmp(p->protocol, "TCP") == 0 && p->syn == 1) {
                syn_count++;
            }
            if (strcmp(p->protocol, "UDP") == 0) {
                udp_count++;
            }
        }

        /* Compare the counts with the limits. */
        if (different_ports > PORT_SCAN_LIMIT) {
            raise_alert(alerts, "PORT SCAN", ip, different_ports);
        }
        if (syn_count > SYN_FLOOD_LIMIT) {
            raise_alert(alerts, "SYN FLOOD", ip, syn_count);
        }
        if (udp_count > UDP_FLOOD_LIMIT) {
            raise_alert(alerts, "UDP FLOOD", ip, udp_count);
        }
    }

    return alerts->count;
}
