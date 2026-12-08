/*
 * stats.c  -  Person 4 "Face" (part 2)
 *
 * Job: the numbers (statistics) and the report file.
 *
 * print_stats writes to a FILE*. That FILE* can be the screen (stdout)
 * or a real file, so the same function is used for both. Nice trick!
 */
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "../include/netguard.h"

#define TOP 5    /* we show the top 5 */

/* Puts (name, value) in a small "top 5" table, kept sorted from biggest to smallest. */
static void top_insert(char names[TOP][16], int values[TOP], const char *name, int value)
{
    for (int i = 0; i < TOP; i++) {
        if (value > values[i]) {
            /* move the smaller ones down by one place, then insert */
            for (int j = TOP - 1; j > i; j--) {
                values[j] = values[j - 1];
                strcpy(names[j], names[j - 1]);
            }
            values[i] = value;
            strcpy(names[i], name);
            return;
        }
    }
}

static int port_hits[65536];   /* how many packets went to each port */

/* Shows a percentage with a small bar, e.g.  TCP   120  (60.0%)  ############  */
static void print_bar(FILE *out, const char *label, int value, int total)
{
    double percent = total > 0 ? 100.0 * value / total : 0;
    fprintf(out, "  %-5s %7d  (%5.1f%%)  ", label, value, percent);
    for (int i = 0; i < (int) (percent / 5); i++) fputc('#', out);
    fputc('\n', out);
}

void print_stats(FILE *out, const App *app)
{
    const PacketList *list = &app->packets;
    int tcp = 0, udp = 0, icmp = 0;
    long long bytes = 0;

    if (list->count == 0) {
        fprintf(out, "  No packets loaded yet.\n");
        return;
    }

    memset(port_hits, 0, sizeof(port_hits));
    for (int i = 0; i < list->count; i++) {
        const Packet *p = &list->items[i];
        if      (strcmp(p->protocol, "TCP") == 0) tcp++;
        else if (strcmp(p->protocol, "UDP") == 0) udp++;
        else                                      icmp++;
        bytes += p->size;
        if (p->dst_port > 0 && p->dst_port < 65536) port_hits[p->dst_port]++;
    }
    double duration = list->items[list->count - 1].time - list->items[0].time;

    fprintf(out, "  Packets        : %d\n", list->count);
    fprintf(out, "  Bytes          : %lld\n", bytes);
    fprintf(out, "  Duration       : %.1f seconds\n", duration);
    if (duration > 0) {
        fprintf(out, "  Speed          : %.1f packets/second\n", list->count / duration);
    }
    fprintf(out, "  Different IPs  : %d senders\n", app->index.table.ip_count);

    fprintf(out, "\n  Protocols\n");
    print_bar(out, "TCP", tcp, list->count);
    print_bar(out, "UDP", udp, list->count);
    print_bar(out, "ICMP", icmp, list->count);

    /* top 5 senders: we walk through the hash table (one entry per IP) */
    char names[TOP][16] = {{0}};
    int  values[TOP] = {0};
    for (int b = 0; b < HASH_SIZE; b++) {
        for (IpEntry *e = app->index.table.buckets[b]; e != NULL; e = e->next) {
            top_insert(names, values, e->ip, e->count);
        }
    }
    fprintf(out, "\n  Top %d most active IPs (packets sent)\n", TOP);
    for (int i = 0; i < TOP && values[i] > 0; i++) {
        fprintf(out, "  %d. %-15s %7d\n", i + 1, names[i], values[i]);
    }

    /* top 5 destination ports */
    char port_names[TOP][16] = {{0}};
    int  port_values[TOP] = {0};
    for (int port = 1; port < 65536; port++) {
        if (port_hits[port] > port_values[TOP - 1]) {
            char text[16];
            sprintf(text, "%d", port);
            top_insert(port_names, port_values, text, port_hits[port]);
        }
    }
    fprintf(out, "\n  Top %d destination ports\n", TOP);
    for (int i = 0; i < TOP && port_values[i] > 0; i++) {
        fprintf(out, "  %d. port %-6s %7d\n", i + 1, port_names[i], port_values[i]);
    }

    /* alerts by severity */
    int sev[4] = {0};
    for (const Alert *a = app->alerts.head; a != NULL; a = a->next) {
        sev[a->severity]++;
    }
    fprintf(out, "\n  Alerts         : %d  (HIGH %d, MEDIUM %d, LOW %d)\n",
            app->alerts.count, sev[SEV_HIGH], sev[SEV_MEDIUM], sev[SEV_LOW]);
}

int save_report(const char *filename, const App *app)
{
    FILE *f = fopen(filename, "w");
    if (f == NULL) {
        return 0;
    }

    time_t now = time(NULL);
    fprintf(f, "==============================================\n");
    fprintf(f, "              NETGUARD REPORT\n");
    fprintf(f, "==============================================\n");
    fprintf(f, "Date: %s\n", ctime(&now));

    fprintf(f, "SETTINGS\n");
    fprintf(f, "  Time window      : %.1f seconds\n", app->config.window);
    fprintf(f, "  Port scan limit  : %d ports\n", app->config.port_scan_limit);
    fprintf(f, "  SYN flood limit  : %d SYN\n", app->config.syn_flood_limit);
    fprintf(f, "  UDP flood limit  : %d packets\n", app->config.udp_flood_limit);
    fprintf(f, "  ICMP flood limit : %d packets\n\n", app->config.icmp_flood_limit);

    fprintf(f, "STATISTICS\n");
    print_stats(f, app);

    fprintf(f, "\nALERTS\n");
    if (app->alerts.count == 0) {
        fprintf(f, "  No alerts. Everything looks normal.\n");
    }
    for (const Alert *a = app->alerts.head; a != NULL; a = a->next) {
        print_alert(f, a);
    }

    fclose(f);
    return 1;
}
