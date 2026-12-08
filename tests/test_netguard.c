/*
 * test_netguard.c  -  automatic tests.
 *
 * Each CHECK says what should be true. If it is false, we print FAIL.
 * Run them after every change, to be sure nothing is broken:
 *
 *     (the commands are in README.md, part "Run the tests")
 *     ./run_tests
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../include/netguard.h"

static int passed = 0, failed = 0;

#define CHECK(condition, message)                                  \
    do {                                                           \
        if (condition) { passed++; printf("  ok    %s\n", message); } \
        else           { failed++; printf("  FAIL  %s\n", message); } \
    } while (0)

static App app;

/* Is there an alert of this type in the list? */
static int has_alert(const char *type)
{
    for (const Alert *a = app.alerts.head; a != NULL; a = a->next) {
        if (strcmp(a->type, type) == 0) return 1;
    }
    return 0;
}

static void test_text_file(void)
{
    printf("\nText file + detection\n");
    packet_list_clear(&app.packets);
    int n = load_text_file("data/test1.txt", &app.packets);
    CHECK(n == 662, "data/test1.txt has 662 packets");
    detect_all(&app.packets, &app.config, &app.alerts);
    CHECK(app.alerts.count == 6, "6 alerts found");
    CHECK(has_alert("PORT SCAN"),   "port scan detected");
    CHECK(has_alert("SYN FLOOD"),   "SYN flood detected");
    CHECK(has_alert("UDP FLOOD"),   "UDP flood detected");
    CHECK(has_alert("ICMP FLOOD"),  "ICMP flood detected");
    CHECK(has_alert("BAD FLAGS"),   "bad flags detected");
    CHECK(has_alert("LAND ATTACK"), "land attack detected");
    CHECK(load_text_file("does_not_exist.txt", &app.packets) == -1, "missing file returns -1");
}

static void test_settings(void)
{
    printf("\nSettings\n");
    app.config.port_scan_limit = 40;            /* the scan touches 30 ports: no alert now */
    detect_all(&app.packets, &app.config, &app.alerts);
    CHECK(!has_alert("PORT SCAN"), "no port scan when the limit is 40");
    config_default(&app.config);
    detect_all(&app.packets, &app.config, &app.alerts);
    CHECK(has_alert("PORT SCAN"), "port scan again with the default limit");
}

static void test_parse_frame(void)
{
    printf("\nReading raw bytes\n");
    /* Ethernet + IPv4 + TCP SYN from 192.168.1.5:4444 to 10.0.0.1:80 */
    unsigned char f[54] = {0};
    f[12] = 0x08; f[13] = 0x00;                         /* IPv4 */
    f[14] = 0x45; f[23] = 6;                            /* IP header, TCP */
    f[26] = 192; f[27] = 168; f[28] = 1; f[29] = 5;
    f[30] = 10;  f[31] = 0;   f[32] = 0; f[33] = 1;
    f[34] = 0x11; f[35] = 0x5C;                         /* port 4444 */
    f[36] = 0x00; f[37] = 0x50;                         /* port 80   */
    f[47] = FLAG_SYN;
    Packet p;
    int ok = parse_frame(f, 54, 54, 1, 0.0, &p);
    CHECK(ok, "frame is understood");
    CHECK(strcmp(p.src_ip, "192.168.1.5") == 0 && strcmp(p.dst_ip, "10.0.0.1") == 0, "IP addresses");
    CHECK(p.src_port == 4444 && p.dst_port == 80, "ports");
    CHECK(strcmp(p.protocol, "TCP") == 0 && p.flags == FLAG_SYN, "protocol and SYN flag");
    f[13] = 0xDD;                                       /* IPv6: must be skipped */
    CHECK(!parse_frame(f, 54, 54, 1, 0.0, &p), "IPv6 frame is skipped");
}

static void test_pcap_round_trip(void)
{
    printf("\nWireshark files\n");
    CHECK(save_pcap_file("tests/tmp_test.pcap", &app.packets), "save as .pcap");
    PacketList copy;
    packet_list_init(&copy);
    int n = load_pcap_file("tests/tmp_test.pcap", &copy);
    CHECK(n == app.packets.count, "same number of packets after reading it back");
    int same = 1;
    for (int i = 0; i < n && i < app.packets.count; i++) {
        Packet *a = &app.packets.items[i], *b = &copy.items[i];
        if (strcmp(a->src_ip, b->src_ip) || strcmp(a->dst_ip, b->dst_ip) || a->src_port != b->src_port
            || a->dst_port != b->dst_port || strcmp(a->protocol, b->protocol) || a->flags != b->flags) {
            same = 0;
        }
    }
    CHECK(same, "every packet is the same after reading it back");
    AlertList alerts;
    alert_list_init(&alerts);
    detect_all(&copy, &app.config, &alerts);
    CHECK(alerts.count == 6, "same 6 alerts from the .pcap file");
    detect_reset(&alerts);
    packet_list_free(&copy);
    remove("tests/tmp_test.pcap");
    CHECK(load_pcap_file("data/test1.txt", &copy) == -1, "a text file is not taken for a .pcap");
    packet_list_free(&copy);
    detect_all(&app.packets, &app.config, &app.alerts);   /* the trackers were reset above */
}

static void test_search(void)
{
    printf("\nSearch\n");
    index_build(&app.index, &app.packets);
    int all_same = 1;
    for (int i = 0; i < app.packets.count; i++) {
        const char *ip = app.packets.items[i].src_ip;
        int a = search_sequential(&app.packets, ip, NULL);
        int b = search_binary(&app.packets, &app.index, ip, NULL);
        int c = search_hash(&app.index, ip, NULL);
        if (a != b || b != c) all_same = 0;
    }
    CHECK(all_same, "the 3 methods always find the same number of packets");
    CHECK(search_hash(&app.index, "172.16.0.99", NULL) == 150, "172.16.0.99 sent 150 packets");
    CHECK(search_binary(&app.packets, &app.index, "1.2.3.4", NULL) == 0, "unknown IP: 0 found");
    CHECK(search_by_protocol(&app.packets, "ICMP", NULL) == 80, "80 ICMP packets");
    CHECK(app.index.table.ip_count == 8, "8 different senders");
}

static void test_simulation(void)
{
    printf("\nSimulation (false alarms)\n");
    int false_alarms = 0;
    for (int run = 0; run < 20; run++) {
        srand(run);
        packet_list_clear(&app.packets);
        simulate_traffic(&app.packets, 60, 0);          /* normal traffic only */
        false_alarms += detect_all(&app.packets, &app.config, &app.alerts);
    }
    CHECK(false_alarms == 0, "normal traffic gives no alert (20 runs)");

    packet_list_clear(&app.packets);
    simulate_traffic(&app.packets, 60, 1);
    detect_all(&app.packets, &app.config, &app.alerts);
    CHECK(has_alert("PORT SCAN") && has_alert("SYN FLOOD") && has_alert("UDP FLOOD")
          && has_alert("ICMP FLOOD"), "all attacks found in simulated traffic");
}

int main(void)
{
    packet_list_init(&app.packets);
    alert_list_init(&app.alerts);
    config_default(&app.config);
    index_init(&app.index);

    test_text_file();
    test_settings();
    test_parse_frame();
    test_pcap_round_trip();
    test_search();
    test_simulation();

    printf("\n%d passed, %d failed\n", passed, failed);

    detect_reset(&app.alerts);
    packet_list_free(&app.packets);
    index_free(&app.index);
    return failed == 0 ? 0 : 1;
}
