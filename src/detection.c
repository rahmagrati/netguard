/*
 * detection.c  -  Person 2 "Brain"
 *
 * Job: look at each packet and decide if something is suspicious.
 *
 * The idea: we keep a "tracker" for every computer (every source IP).
 * The tracker counts what this computer did during the last few seconds
 * (the TIME WINDOW, 5 seconds by default):
 *
 *   - how many DIFFERENT ports it touched    -> too many = PORT SCAN
 *   - how many SYN packets it sent           -> too many = SYN FLOOD
 *   - how many UDP packets it sent           -> too many = UDP FLOOD
 *   - how many ICMP (ping) packets it sent   -> too many = ICMP FLOOD
 *
 * When the window is over, the counters go back to zero.
 *
 * We also look for packets that should never exist (ANOMALIES):
 *   - BAD FLAGS : TCP flags that make no sense (SYN+FIN, no flag at all,
 *                 FIN+PSH+URG "Xmas"). Hackers use them to probe computers.
 *   - LAND      : a packet "from" the victim "to" itself, same IP and port.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../include/netguard.h"

/* The kinds of alerts, used as positions in the tracker's 'current' array. */
enum { A_PORT_SCAN, A_SYN_FLOOD, A_UDP_FLOOD, A_ICMP_FLOOD, A_BAD_FLAGS, A_LAND, A_KINDS };
static const char *ALERT_NAMES[A_KINDS] = {
    "PORT SCAN", "SYN FLOOD", "UDP FLOOD", "ICMP FLOOD", "BAD FLAGS", "LAND ATTACK"
};

#define MAX_PORTS 256   /* we remember up to 256 different ports per window */

/* What we know about one computer during the current window. */
typedef struct {
    char   ip[16];
    double window_start;          /* when the current window started          */
    int    ports[MAX_PORTS];      /* the different ports it touched           */
    int    port_count;
    int    syn_count;
    int    udp_count;
    int    icmp_count;
    int    anomaly_count[2];      /* bad flags, land                          */
    Alert *current[A_KINDS];      /* alert already raised in this window      */
} Tracker;

/* All trackers, in a growing array (same idea as the PacketList). */
static Tracker *trackers = NULL;
static int      tracker_count = 0;
static int      tracker_capacity = 0;

/* ------------------------------------------------------------------ */

void config_default(Config *cfg)
{
    cfg->window           = 5.0;
    cfg->port_scan_limit  = 20;
    cfg->syn_flood_limit  = 100;
    cfg->udp_flood_limit  = 200;
    cfg->icmp_flood_limit = 50;
}

const char *severity_name(Severity s)
{
    if (s == SEV_HIGH)   return "HIGH";
    if (s == SEV_MEDIUM) return "MEDIUM";
    return "LOW";
}

void detect_reset(AlertList *alerts)
{
    free(trackers);
    trackers = NULL;
    tracker_count = 0;
    tracker_capacity = 0;
    alert_list_clear(alerts);   /* trackers point to alerts, so both go together */
}

/* Finds the tracker of this IP, or creates a new one. */
static Tracker *get_tracker(const char *ip, double now)
{
    for (int i = 0; i < tracker_count; i++) {
        if (strcmp(trackers[i].ip, ip) == 0) {
            return &trackers[i];
        }
    }
    if (tracker_count == tracker_capacity) {
        int new_capacity = tracker_capacity == 0 ? 32 : tracker_capacity * 2;
        Tracker *bigger = realloc(trackers, new_capacity * sizeof(Tracker));
        if (bigger == NULL) return NULL;
        trackers = bigger;
        tracker_capacity = new_capacity;
    }
    Tracker *t = &trackers[tracker_count++];
    memset(t, 0, sizeof(Tracker));
    strcpy(t->ip, ip);
    t->window_start = now;
    return t;
}

/* A count went over its limit: create the alert, or update it if it exists.
   Returns the alert only if it is NEW (so live capture can show it at once). */
static Alert *raise_or_update(Tracker *t, int kind, const Packet *p, int count,
                              int limit, AlertList *alerts)
{
    /* HIGH if the count is more than twice the limit, otherwise MEDIUM */
    Severity sev = (count > 2 * limit) ? SEV_HIGH : SEV_MEDIUM;
    if (kind == A_LAND) sev = SEV_HIGH;

    if (t->current[kind] != NULL) {             /* already raised: just update it */
        t->current[kind]->count = count;
        t->current[kind]->severity = sev;
        strcpy(t->current[kind]->dst_ip, p->dst_ip);
        return NULL;
    }

    Alert a;
    memset(&a, 0, sizeof(a));
    a.time = p->time;
    strcpy(a.type, ALERT_NAMES[kind]);
    strcpy(a.src_ip, p->src_ip);
    strcpy(a.dst_ip, p->dst_ip);
    a.count = count;
    a.severity = sev;
    t->current[kind] = alert_list_add(alerts, &a);
    return t->current[kind];
}

Alert *detect_packet(const Packet *p, const Config *cfg, AlertList *alerts)
{
    Tracker *t = get_tracker(p->src_ip, p->time);
    if (t == NULL) return NULL;
    Alert *new_alert = NULL;
    Alert *a;

    /* 1. Is the window over? Then start a new one: counters back to zero. */
    if (p->time - t->window_start > cfg->window) {
        t->window_start = p->time;
        t->port_count = t->syn_count = t->udp_count = t->icmp_count = 0;
        t->anomaly_count[0] = t->anomaly_count[1] = 0;
        for (int k = 0; k < A_KINDS; k++) t->current[k] = NULL;
    }

    int is_tcp = strcmp(p->protocol, "TCP") == 0;
    int is_udp = strcmp(p->protocol, "UDP") == 0;

    /* 2. Port scan: count the different destination ports.
          We only count "knocks on a door", not normal answers:
          - TCP without ACK (a SYN, or a strange probe). Answers always have ACK.
          - UDP coming from a port >= 1024. Answers from services (DNS = 53...)
            come from a small port and go to many random ports: that is normal. */
    int knock = (is_tcp && !(p->flags & FLAG_ACK)) || (is_udp && p->src_port >= 1024);
    if (knock) {
        int known = 0;
        for (int i = 0; i < t->port_count; i++) {
            if (t->ports[i] == p->dst_port) { known = 1; break; }
        }
        if (!known && t->port_count < MAX_PORTS) {
            t->ports[t->port_count++] = p->dst_port;
        }
        if (t->port_count > cfg->port_scan_limit) {
            a = raise_or_update(t, A_PORT_SCAN, p, t->port_count, cfg->port_scan_limit, alerts);
            if (a) new_alert = a;
        }
    }

    /* 3. SYN flood: SYN without ACK = someone opening a new connection. */
    if (is_tcp && (p->flags & FLAG_SYN) && !(p->flags & FLAG_ACK)) {
        t->syn_count++;
        if (t->syn_count > cfg->syn_flood_limit) {
            a = raise_or_update(t, A_SYN_FLOOD, p, t->syn_count, cfg->syn_flood_limit, alerts);
            if (a) new_alert = a;
        }
    }

    /* 4. UDP flood */
    if (is_udp) {
        t->udp_count++;
        if (t->udp_count > cfg->udp_flood_limit) {
            a = raise_or_update(t, A_UDP_FLOOD, p, t->udp_count, cfg->udp_flood_limit, alerts);
            if (a) new_alert = a;
        }
    }

    /* 5. ICMP flood ("ping flood") */
    if (strcmp(p->protocol, "ICMP") == 0) {
        t->icmp_count++;
        if (t->icmp_count > cfg->icmp_flood_limit) {
            a = raise_or_update(t, A_ICMP_FLOOD, p, t->icmp_count, cfg->icmp_flood_limit, alerts);
            if (a) new_alert = a;
        }
    }

    /* 6. Anomalies: impossible TCP flags */
    if (is_tcp) {
        int f = p->flags;
        int bad = ((f & FLAG_SYN) && (f & FLAG_FIN))                       /* SYN + FIN    */
               || (f == 0 && p->dst_port != 0)                              /* "NULL" scan  */
               || ((f & FLAG_FIN) && (f & FLAG_PSH) && (f & FLAG_URG));     /* "Xmas" scan  */
        if (bad) {
            t->anomaly_count[0]++;
            a = raise_or_update(t, A_BAD_FLAGS, p, t->anomaly_count[0], 1000, alerts);
            if (a) new_alert = a;
        }
    }

    /* 7. Anomaly: LAND attack (same IP and port on both sides) */
    if ((is_tcp || is_udp) && strcmp(p->src_ip, p->dst_ip) == 0 && p->src_port == p->dst_port) {
        t->anomaly_count[1]++;
        a = raise_or_update(t, A_LAND, p, t->anomaly_count[1], 1, alerts);
        if (a) new_alert = a;
    }

    return new_alert;
}

int detect_all(const PacketList *packets, const Config *cfg, AlertList *alerts)
{
    detect_reset(alerts);                  /* start from zero */
    for (int i = 0; i < packets->count; i++) {
        detect_packet(&packets->items[i], cfg, alerts);
    }
    return alerts->count;
}
