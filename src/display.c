/*
 * display.c  -  Person 4 "Face"
 *
 * Job: everything the user sees and types: the menu, the lists of
 * packets and alerts, the search screens and the settings.
 *
 * The Face does not do the hard work itself: it calls the Eyes (load),
 * the Brain (detect), and the Memory (store, search), then shows the result.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "../include/netguard.h"

#define MAX_SHOWN    40              /* we never print more than this many lines at once */
#define REPORT_FILE  "report.txt"

/* ======================== Small helpers ========================= */

/* Reads one line typed by the user and removes the Enter at the end. */
static void read_line(char *buffer, int size)
{
    if (fgets(buffer, size, stdin) == NULL) {
        strcpy(buffer, "0");          /* end of input: behave like "Quit" */
        return;
    }
    buffer[strcspn(buffer, "\r\n")] = '\0';
}

/* Asks a question. If the user just presses Enter, we use the default value. */
static void ask_text(const char *question, const char *default_value, char *answer, int size)
{
    if (default_value && default_value[0]) printf("%s [%s]: ", question, default_value);
    else                                    printf("%s: ", question);
    read_line(answer, size);
    if (answer[0] == '\0' && default_value) {
        strcpy(answer, default_value);
    }
}

static int ask_int(const char *question, int default_value)
{
    char text[64], def[32];
    sprintf(def, "%d", default_value);
    ask_text(question, def, text, sizeof(text));
    return atoi(text);
}

static void wait_enter(void)
{
    char tmp[8];
    printf("\n(press Enter to go back to the menu)");
    read_line(tmp, sizeof(tmp));
}

/* ======================== Printing ============================== */

void print_packet(FILE *out, const Packet *p)
{
    char flags[32];
    flags_to_text(p->flags, flags);
    if (strcmp(p->protocol, "ICMP") == 0) strcpy(flags, "");
    fprintf(out, "  %8.3f  %15s:%-5d -> %15s:%-5d  %-4s %5d  %s\n",
            p->time, p->src_ip, p->src_port, p->dst_ip, p->dst_port,
            p->protocol, p->size, flags);
}

static void print_packet_header(void)
{
    printf("  %8s  %21s    %21s  %-4s %5s  %s\n",
           "TIME(s)", "FROM", "TO", "PROT", "SIZE", "FLAGS");
}

void print_alert(FILE *out, const Alert *a)
{
    const char *what;
    if      (strcmp(a->type, "PORT SCAN") == 0) what = "different ports";
    else if (strcmp(a->type, "BAD FLAGS") == 0) what = "strange packets";
    else if (strcmp(a->type, "LAND ATTACK") == 0) what = "packets to itself";
    else                                          what = "packets";

    fprintf(out, "  [%-6s] at %7.2fs  %-11s %15s -> %-15s : %d %s\n",
            severity_name(a->severity), a->time, a->type,
            a->src_ip, a->dst_ip, a->count, what);
}

/* Prints the packets whose positions are in 'results' (at most MAX_SHOWN). */
static void print_results(const App *app, const int *results, int n)
{
    if (n == 0) {
        printf("  Nothing found.\n");
        return;
    }
    print_packet_header();
    for (int i = 0; i < n && i < MAX_SHOWN; i++) {
        print_packet(stdout, &app->packets.items[results[i]]);
    }
    if (n > MAX_SHOWN) {
        printf("  ... and %d more.\n", n - MAX_SHOWN);
    }
    printf("  %d packet(s) found.\n", n);
}

/* ======================== Menu actions ========================== */

/* After any load: the Brain checks everything, the Memory builds its index. */
static void after_load(App *app, int loaded, const char *source)
{
    if (loaded < 0) {
        printf("  Could not read \"%s\". Check the name and the folder.\n", source);
        packet_list_clear(&app->packets);
    } else if (loaded == 0) {
        printf("  No IPv4 TCP/UDP/ICMP packets found in \"%s\".\n", source);
    }
    detect_all(&app->packets, &app->config, &app->alerts);
    index_build(&app->index, &app->packets);
    if (loaded > 0) {
        printf("  %d packets loaded, %d alert(s) found.\n", app->packets.count, app->alerts.count);
        if (app->alerts.count > 0) printf("  Choose 6 to see the alerts.\n");
    }
}

static void menu_load_text(App *app)
{
    char name[256];
    ask_text("Text file name", "data/test1.txt", name, sizeof(name));
    packet_list_clear(&app->packets);
    after_load(app, load_text_file(name, &app->packets), name);
}

static void menu_load_pcap(App *app)
{
    char name[256];
    printf("  Tip: in Wireshark, use File > Save As, then pick a name ending in .pcap or .pcapng\n");
    ask_text("Wireshark file name", "data/sample.pcap", name, sizeof(name));
    packet_list_clear(&app->packets);
    after_load(app, load_pcap_file(name, &app->packets), name);
}

static void menu_live(App *app)
{
    printf("  Your network cards:\n");
    int n = live_list_interfaces();
    if (n <= 0) return;
    printf("  (Wi-Fi or Ethernet is usually the right one.)\n");
    int choice  = ask_int("Card number", 1);
    int seconds = ask_int("How many seconds", 30);
    if (choice < 1 || choice > n || seconds < 1) {
        printf("  Wrong number.\n");
        return;
    }
    packet_list_clear(&app->packets);
    detect_reset(&app->alerts);
    int captured = live_capture(app, choice, seconds);
    if (captured >= 0) {
        index_build(&app->index, &app->packets);
        printf("  Done: %d packets captured, %d alert(s).\n", captured, app->alerts.count);
    }
}

static void menu_simulation(App *app)
{
    int seconds = ask_int("How many seconds of fake traffic", 60);
    char answer[8];
    ask_text("Add attacks? (y/n)", "y", answer, sizeof(answer));
    packet_list_clear(&app->packets);
    int n = simulate_traffic(&app->packets, seconds, answer[0] == 'y' || answer[0] == 'Y');
    after_load(app, n, "simulation");
}

static void menu_show_packets(const App *app)
{
    if (app->packets.count == 0) {
        printf("  No packets. Load something first (options 1 to 4).\n");
        return;
    }
    print_packet_header();
    for (int i = 0; i < app->packets.count && i < MAX_SHOWN; i++) {
        print_packet(stdout, &app->packets.items[i]);
    }
    if (app->packets.count > MAX_SHOWN) {
        printf("  ... and %d more. Use Search (7) to find specific packets.\n",
               app->packets.count - MAX_SHOWN);
    }
}

static void menu_show_alerts(const App *app)
{
    if (app->alerts.count == 0) {
        printf("  No alerts. Everything looks normal.\n");
        return;
    }
    for (const Alert *a = app->alerts.head; a != NULL; a = a->next) {
        print_alert(stdout, a);
    }
    printf("  %d alert(s).\n", app->alerts.count);
}

/* How many times can we cut n in two? (about the number of steps of a binary search) */
static int log2_int(int n)
{
    int steps = 0;
    while (n > 1) { n /= 2; steps++; }
    return steps;
}

/* Measures how long one search method takes. One search is too fast to
   measure, so we repeat it again and again for about 0.3 second. */
static double time_search(const App *app, const char *ip, int method, int *found)
{
    long repeat = 0;
    clock_t start = clock();
    do {
        for (int r = 0; r < 100; r++) {
            if      (method == 1) *found = search_sequential(&app->packets, ip, NULL);
            else if (method == 2) *found = search_binary(&app->packets, &app->index, ip, NULL);
            else                  *found = search_hash(&app->index, ip, NULL);
        }
        repeat += 100;
    } while (clock() - start < CLOCKS_PER_SEC * 3 / 10);
    double seconds = (double) (clock() - start) / CLOCKS_PER_SEC;
    return seconds * 1e6 / repeat;          /* microseconds for ONE search */
}

static void menu_search(App *app)
{
    char text[64];

    if (app->packets.count == 0) {
        printf("  No packets. Load something first (options 1 to 4).\n");
        return;
    }
    printf("  1. Packets sent by an IP - sequential search\n");
    printf("  2. Packets sent by an IP - binary search\n");
    printf("  3. Packets sent by an IP - hash table\n");
    printf("  4. Compare the speed of the 3 methods\n");
    printf("  5. Packets by port\n");
    printf("  6. Packets by protocol\n");
    printf("  7. Alerts by severity\n");
    int choice = ask_int("Your choice", 3);

    /* room for the answers: at most every packet */
    int *results = malloc(app->packets.count * sizeof(int));
    if (results == NULL) return;
    int n;

    if (choice >= 1 && choice <= 4) {
        const char *example = app->alerts.head ? app->alerts.head->src_ip : app->packets.items[0].src_ip;
        ask_text("IP", example, text, sizeof(text));
    }

    switch (choice) {
    case 1: n = search_sequential(&app->packets, text, results);           print_results(app, results, n); break;
    case 2: n = search_binary(&app->packets, &app->index, text, results);  print_results(app, results, n); break;
    case 3: n = search_hash(&app->index, text, results);                   print_results(app, results, n); break;
    case 4: {
        int f1, f2, f3;
        printf("  Measuring (about 1 second)...\n");
        double t1 = time_search(app, text, 1, &f1);
        double t2 = time_search(app, text, 2, &f2);
        double t3 = time_search(app, text, 3, &f3);
        printf("  Time for ONE search:\n");
        printf("  Sequential : %10.3f microseconds  (%d found)\n", t1, f1);
        printf("  Binary     : %10.3f microseconds  (%d found)\n", t2, f2);
        printf("  Hash table : %10.3f microseconds  (%d found)\n", t3, f3);
        printf("  With %d packets: sequential looks at all %d, binary at about %d, hash at about 1.\n",
               app->packets.count, app->packets.count, (int) (1 + log2_int(app->packets.count)));
        break;
    }
    case 5:
        n = search_by_port(&app->packets, ask_int("Port", 80), results);
        print_results(app, results, n);
        break;
    case 6:
        ask_text("Protocol (TCP, UDP or ICMP)", "TCP", text, sizeof(text));
        for (char *c = text; *c; c++) if (*c >= 'a' && *c <= 'z') *c -= 32;   /* to UPPERCASE */
        n = search_by_protocol(&app->packets, text, results);
        print_results(app, results, n);
        break;
    case 7: {
        int level = ask_int("Severity: 1 = LOW, 2 = MEDIUM, 3 = HIGH", 3);
        int count = 0;
        for (const Alert *a = app->alerts.head; a != NULL; a = a->next) {
            if ((int) a->severity == level) { print_alert(stdout, a); count++; }
        }
        printf("  %d alert(s).\n", count);
        break;
    }
    default:
        printf("  Unknown choice.\n");
    }
    free(results);
}

static void menu_settings(App *app)
{
    Config *c = &app->config;
    printf("  Press Enter to keep the value in [brackets].\n");
    c->window           = ask_int("Time window (seconds)", (int) c->window);
    c->port_scan_limit  = ask_int("Port scan: alert above how many ports", c->port_scan_limit);
    c->syn_flood_limit  = ask_int("SYN flood: alert above how many SYN", c->syn_flood_limit);
    c->udp_flood_limit  = ask_int("UDP flood: alert above how many UDP", c->udp_flood_limit);
    c->icmp_flood_limit = ask_int("ICMP flood: alert above how many pings", c->icmp_flood_limit);

    /* keep the values sensible */
    if (c->window < 1) c->window = 1;
    if (c->port_scan_limit < 1) c->port_scan_limit = 1;
    if (c->port_scan_limit > 250) c->port_scan_limit = 250;
    if (c->syn_flood_limit < 1) c->syn_flood_limit = 1;
    if (c->udp_flood_limit < 1) c->udp_flood_limit = 1;
    if (c->icmp_flood_limit < 1) c->icmp_flood_limit = 1;

    if (app->packets.count > 0) {           /* check the packets again with the new limits */
        detect_all(&app->packets, &app->config, &app->alerts);
        printf("  Checked again with the new settings: %d alert(s).\n", app->alerts.count);
    }
}

static void menu_save_pcap(const App *app)
{
    char name[256];
    if (app->packets.count == 0) {
        printf("  No packets to save.\n");
        return;
    }
    ask_text("File name", "my_traffic.pcap", name, sizeof(name));
    if (save_pcap_file(name, &app->packets)) {
        printf("  Saved %d packets in %s. You can open it with Wireshark.\n", app->packets.count, name);
    } else {
        printf("  Could not write %s.\n", name);
    }
}

/* ======================== The main menu ========================= */

void run_menu(App *app)
{
    char choice[16];

    printf("\n");
    printf("  ##############################################\n");
    printf("  #   NETGUARD - network intrusion detection   #\n");
    printf("  ##############################################\n");

    while (1) {
        printf("\n  -------------------- MENU --------------------\n");
        printf("   Get packets:\n");
        printf("    1. Load a text file (.txt)\n");
        printf("    2. Load a Wireshark file (.pcap / .pcapng)\n");
        printf("    3. Live capture (watch your network now)\n");
        printf("    4. Simulation (fake traffic with attacks)\n");
        printf("   Look at them:\n");
        printf("    5. Show packets             (%d loaded)\n", app->packets.count);
        printf("    6. Show alerts              (%d found)\n", app->alerts.count);
        printf("    7. Search\n");
        printf("    8. Statistics\n");
        printf("   Other:\n");
        printf("    9. Settings (limits and time window)\n");
        printf("   10. Save report (%s)\n", REPORT_FILE);
        printf("   11. Save packets as .pcap (for Wireshark)\n");
        printf("    0. Quit\n");
        printf("  Your choice: ");
        read_line(choice, sizeof(choice));
        printf("\n");

        int c = (choice[0] == '\0') ? -1 : atoi(choice);
        if (choice[0] != '\0' && c == 0 && strcmp(choice, "0") != 0) c = -1;

        switch (c) {
        case 1:  menu_load_text(app);    break;
        case 2:  menu_load_pcap(app);    break;
        case 3:  menu_live(app);         break;
        case 4:  menu_simulation(app);   break;
        case 5:  menu_show_packets(app); wait_enter(); break;
        case 6:  menu_show_alerts(app);  wait_enter(); break;
        case 7:  menu_search(app);       wait_enter(); break;
        case 8:  print_stats(stdout, app); wait_enter(); break;
        case 9:  menu_settings(app);     break;
        case 10:
            if (save_report(REPORT_FILE, app)) printf("  Report saved in %s\n", REPORT_FILE);
            else                               printf("  Could not write %s\n", REPORT_FILE);
            break;
        case 11: menu_save_pcap(app);    break;
        case 0:
            printf("  Bye!\n");
            return;
        default:
            printf("  Unknown choice. Type a number from 0 to 11.\n");
        }
    }
}
