/*
 * display.c  -  Person 4 "Face"
 *
 * Job: everything the user sees: the menu, the lists,
 * the statistics and the report file.
 */
#include <stdio.h>
#include <string.h>
#include "../include/netguard.h"

#define DEFAULT_FILE   "data/test1.txt"
#define REPORT_FILE    "report.txt"

/* Reads one line typed by the user and removes the Enter at the end. */
static void read_line(char *buffer, int size)
{
    if (fgets(buffer, size, stdin) == NULL) {
        buffer[0] = '\0';
        return;
    }
    buffer[strcspn(buffer, "\r\n")] = '\0';
}

void print_packet(const Packet *p)
{
    printf("  %-15s -> %-15s  port %5d -> %5d  %s  %5d bytes  %s\n",
           p->src_ip, p->dst_ip, p->src_port, p->dst_port,
           p->protocol, p->size, p->syn ? "SYN" : "");
}

void show_packets(const PacketList *list)
{
    if (list->count == 0) {
        printf("  No packets. Load a file first (option 1).\n");
        return;
    }
    for (int i = 0; i < list->count; i++) {
        print_packet(&list->items[i]);
    }
    printf("  (%d packets)\n", list->count);
}

void show_alerts(const AlertList *alerts)
{
    if (alerts->count == 0) {
        printf("  No alerts. Everything looks normal.\n");
        return;
    }
    for (int i = 0; i < alerts->count; i++) {
        const Alert *a = &alerts->items[i];
        if (strcmp(a->type, "PORT SCAN") == 0) {
            printf("  [ALERT] %-9s from %-15s : tried %d different ports\n",
                   a->type, a->src_ip, a->count);
        } else {
            printf("  [ALERT] %-9s from %-15s : sent %d packets\n",
                   a->type, a->src_ip, a->count);
        }
    }
}

/* Counts how many different source IPs there are. */
static int count_sources(const PacketList *list)
{
    int sources = 0;
    for (int i = 0; i < list->count; i++) {
        int new_ip = 1;
        for (int j = 0; j < i; j++) {
            if (strcmp(list->items[i].src_ip, list->items[j].src_ip) == 0) {
                new_ip = 0;
                break;
            }
        }
        sources += new_ip;
    }
    return sources;
}

/* Writes the statistics to 'out'. 'out' can be the screen (stdout) or a file. */
static void write_stats(FILE *out, const PacketList *packets, const AlertList *alerts)
{
    int tcp = 0, udp = 0, syn = 0;
    long bytes = 0;

    for (int i = 0; i < packets->count; i++) {
        const Packet *p = &packets->items[i];
        if (strcmp(p->protocol, "TCP") == 0) tcp++;
        if (strcmp(p->protocol, "UDP") == 0) udp++;
        if (p->syn) syn++;
        bytes += p->size;
    }

    fprintf(out, "  Total packets     : %d\n", packets->count);
    fprintf(out, "  TCP packets       : %d\n", tcp);
    fprintf(out, "  UDP packets       : %d\n", udp);
    fprintf(out, "  SYN packets       : %d\n", syn);
    fprintf(out, "  Total bytes       : %ld\n", bytes);
    fprintf(out, "  Different senders : %d\n", count_sources(packets));
    fprintf(out, "  Alerts            : %d\n", alerts->count);
}

void show_stats(const PacketList *packets, const AlertList *alerts)
{
    write_stats(stdout, packets, alerts);
}

int save_report(const char *filename, const PacketList *packets, const AlertList *alerts)
{
    FILE *file = fopen(filename, "w");
    if (file == NULL) {
        return 0;
    }

    fprintf(file, "NETGUARD REPORT\n");
    fprintf(file, "===============\n\n");
    fprintf(file, "Statistics\n");
    write_stats(file, packets, alerts);

    fprintf(file, "\nAlerts\n");
    if (alerts->count == 0) {
        fprintf(file, "  No alerts.\n");
    }
    for (int i = 0; i < alerts->count; i++) {
        const Alert *a = &alerts->items[i];
        fprintf(file, "  [ALERT] %-9s from %-15s count = %d\n", a->type, a->src_ip, a->count);
    }

    fclose(file);
    return 1;
}

void run_menu(PacketList *packets, AlertList *alerts)
{
    char choice[16];
    char text[256];

    printf("\n=== NETGUARD - simple network intrusion detection ===\n");

    while (1) {
        printf("\n----------- MENU -----------\n");
        printf("  1. Load a packet file\n");
        printf("  2. Show packets\n");
        printf("  3. Show alerts\n");
        printf("  4. Search by IP\n");
        printf("  5. Statistics\n");
        printf("  6. Save report\n");
        printf("  0. Quit\n");
        printf("Your choice: ");
        read_line(choice, sizeof(choice));
        printf("\n");

        if (strcmp(choice, "1") == 0) {
            printf("File name (press Enter for %s): ", DEFAULT_FILE);
            read_line(text, sizeof(text));
            if (text[0] == '\0') {
                strcpy(text, DEFAULT_FILE);
            }
            packet_list_clear(packets);              /* forget the old file */
            int n = load_packets(text, packets);     /* Eyes  */
            if (n < 0) {
                printf("  Could not open \"%s\".\n", text);
                alert_list_clear(alerts);
            } else {
                int a = detect_attacks(packets, alerts);   /* Brain */
                printf("  %d packets loaded, %d alert(s) found.\n", n, a);
            }
        }
        else if (strcmp(choice, "2") == 0) {
            show_packets(packets);
        }
        else if (strcmp(choice, "3") == 0) {
            show_alerts(alerts);
        }
        else if (strcmp(choice, "4") == 0) {
            printf("IP to search: ");
            read_line(text, sizeof(text));
            int n = search_by_ip(packets, text);     /* Memory */
            printf("  %d packet(s) found for %s.\n", n, text);
        }
        else if (strcmp(choice, "5") == 0) {
            show_stats(packets, alerts);
        }
        else if (strcmp(choice, "6") == 0) {
            if (save_report(REPORT_FILE, packets, alerts)) {
                printf("  Report saved in %s\n", REPORT_FILE);
            } else {
                printf("  Could not write %s\n", REPORT_FILE);
            }
        }
        else if (strcmp(choice, "0") == 0) {
            printf("Bye!\n");
            break;
        }
        else {
            printf("  Unknown choice, type a number from 0 to 6.\n");
        }
    }
}
