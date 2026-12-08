/*
 * simulation.c  -  Person 2 "Brain" (part 2)
 *
 * Job: make FAKE traffic, so we can test the Brain without a network.
 *
 * Normal traffic: 5 computers of the "home" network visit websites
 * (port 80 and 443) and ask DNS (port 53), about 20 packets per second.
 *
 * Attacks (if with_attacks = 1), each one a short burst:
 *   - PORT SCAN  from 192.168.1.66 : 40 ports in 4 seconds
 *   - SYN FLOOD  from 172.16.0.99  : 300 SYN in 2 seconds
 *   - UDP FLOOD  from 10.10.10.50  : 400 UDP in 2 seconds
 *   - ICMP FLOOD from 10.10.10.77  : 150 pings in 2 seconds
 *   - BAD FLAGS  from 192.168.1.66 : a few "Xmas" packets
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../include/netguard.h"

/* A random number between min and max (both included). */
static int random_between(int min, int max)
{
    return min + rand() % (max - min + 1);
}

/* Fills a Packet in one line. */
static void make_packet(Packet *p, double time, const char *src, const char *dst,
                        int sport, int dport, const char *proto, int size, int flags)
{
    p->time = time;
    strcpy(p->src_ip, src);
    strcpy(p->dst_ip, dst);
    p->src_port = sport;
    p->dst_port = dport;
    strcpy(p->protocol, proto);
    p->size = size;
    p->flags = flags;
}

/* Used by qsort to put the packets in time order. */
static int compare_time(const void *a, const void *b)
{
    double ta = ((const Packet *) a)->time;
    double tb = ((const Packet *) b)->time;
    return (ta > tb) - (ta < tb);
}

int simulate_traffic(PacketList *list, int seconds, int with_attacks)
{
    const char *clients[5] = { "192.168.1.10", "192.168.1.11", "192.168.1.12",
                               "192.168.1.13", "192.168.1.14" };
    const char *servers[4] = { "142.250.75.14", "157.240.5.35", "104.16.132.229", "20.70.246.20" };
    const char *victim = "192.168.1.20";
    int start = list->count;
    Packet p;

    if (seconds < 10) seconds = 10;

    /* 1. normal traffic: about 20 packets per second */
    for (int i = 0; i < seconds * 20; i++) {
        double t = (rand() % (seconds * 1000)) / 1000.0;
        const char *c = clients[rand() % 5];
        const char *s = servers[rand() % 4];
        int kind = rand() % 10;
        if (kind < 6) {          /* a computer sends to a website */
            make_packet(&p, t, c, s, random_between(49152, 65000), rand() % 2 ? 443 : 80,
                        "TCP", random_between(60, 600), FLAG_ACK | (rand() % 3 == 0 ? FLAG_PSH : 0));
        } else if (kind < 9) {   /* the website answers */
            make_packet(&p, t, s, c, rand() % 2 ? 443 : 80, random_between(49152, 65000),
                        "TCP", random_between(600, 1514), FLAG_ACK);
        } else {                 /* DNS question */
            make_packet(&p, t, c, "8.8.8.8", random_between(49152, 65000), 53, "UDP", 80, 0);
        }
        packet_list_add(list, &p);
    }

    if (with_attacks) {
        /* each attack happens at a random moment */
        double t0;

        /* 2. port scan: one SYN to 40 different ports */
        t0 = random_between(0, seconds - 5);
        for (int port = 1; port <= 40; port++) {
            make_packet(&p, t0 + port * 0.1, "192.168.1.66", victim, 40000, port * 25,
                        "TCP", 60, FLAG_SYN);
            packet_list_add(list, &p);
        }
        /* a few "Xmas" packets (FIN+PSH+URG): an anomaly */
        for (int i = 0; i < 3; i++) {
            make_packet(&p, t0 + 4.5 + i * 0.1, "192.168.1.66", victim, 40001, 22,
                        "TCP", 60, FLAG_FIN | FLAG_PSH | FLAG_URG);
            packet_list_add(list, &p);
        }

        /* 3. SYN flood: 300 SYN to the web server in 2 seconds */
        t0 = random_between(0, seconds - 3);
        for (int i = 0; i < 300; i++) {
            make_packet(&p, t0 + i * 2.0 / 300, "172.16.0.99", victim,
                        random_between(1024, 65000), 80, "TCP", 60, FLAG_SYN);
            packet_list_add(list, &p);
        }

        /* 4. UDP flood: 400 UDP packets in 2 seconds */
        t0 = random_between(0, seconds - 3);
        for (int i = 0; i < 400; i++) {
            make_packet(&p, t0 + i * 2.0 / 400, "10.10.10.50", victim,
                        random_between(1024, 65000), 53, "UDP", 512, 0);
            packet_list_add(list, &p);
        }

        /* 5. ICMP flood: 150 pings in 2 seconds */
        t0 = random_between(0, seconds - 3);
        for (int i = 0; i < 150; i++) {
            make_packet(&p, t0 + i * 2.0 / 150, "10.10.10.77", victim, 0, 0, "ICMP", 98, 0);
            packet_list_add(list, &p);
        }
    }

    /* put all the new packets in time order */
    qsort(list->items + start, list->count - start, sizeof(Packet), compare_time);
    return list->count - start;
}
