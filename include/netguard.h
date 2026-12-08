/*
 * netguard.h  -  shared definitions for the whole team.
 *
 * Every .c file includes this file, so everyone uses the same
 * structures and knows the names of everyone else's functions.
 */
#ifndef NETGUARD_H
#define NETGUARD_H

/* ------------------------------------------------------------------ */
/*  Limits used by the Brain to decide what is an attack.              */
/*  Change these numbers to make NETGUARD more or less strict.         */
/* ------------------------------------------------------------------ */
#define PORT_SCAN_LIMIT  20   /* more than 20 different ports  = port scan */
#define SYN_FLOOD_LIMIT  100  /* more than 100 SYN packets     = SYN flood */
#define UDP_FLOOD_LIMIT  100  /* more than 100 UDP packets     = UDP flood */

/* ------------------------------------------------------------------ */
/*  The data                                                           */
/* ------------------------------------------------------------------ */

/* One network packet (one line of the data file). */
typedef struct {
    char src_ip[16];   /* who sent it,     e.g. "192.168.1.10" */
    char dst_ip[16];   /* who receives it, e.g. "10.0.0.5"     */
    int  src_port;     /* sender port,     e.g. 51000          */
    int  dst_port;     /* receiver port,   e.g. 80             */
    char protocol[4];  /* "TCP" or "UDP"                       */
    int  size;         /* size in bytes                        */
    int  syn;          /* 1 if the TCP SYN flag is set, else 0 */
} Packet;

/* One alert raised by the Brain. */
typedef struct {
    char type[16];     /* "PORT SCAN", "SYN FLOOD" or "UDP FLOOD" */
    char src_ip[16];   /* the suspicious computer                 */
    int  count;        /* how many ports / packets we counted     */
} Alert;

/* A list of packets that grows when it is full (Memory). */
typedef struct {
    Packet *items;     /* the packets                     */
    int     count;     /* how many packets are stored     */
    int     capacity;  /* how many packets fit right now  */
} PacketList;

/* A list of alerts that grows when it is full (Memory). */
typedef struct {
    Alert *items;
    int    count;
    int    capacity;
} AlertList;

/* ------------------------------------------------------------------ */
/*  Person 1 "Eyes"  -  capture.c                                      */
/* ------------------------------------------------------------------ */
/* Reads packets from a text file and adds them to the list.
   Returns how many packets were read, or -1 if the file can't be opened. */
int load_packets(const char *filename, PacketList *list);

/* ------------------------------------------------------------------ */
/*  Person 2 "Brain"  -  detection.c                                   */
/* ------------------------------------------------------------------ */
/* Looks at all packets and fills the alert list. Returns the number of alerts. */
int detect_attacks(const PacketList *packets, AlertList *alerts);

/* ------------------------------------------------------------------ */
/*  Person 3 "Memory"  -  storage.c                                    */
/* ------------------------------------------------------------------ */
void packet_list_init(PacketList *list);
int  packet_list_add(PacketList *list, Packet p);   /* 1 = ok, 0 = no memory */
void packet_list_clear(PacketList *list);
void packet_list_free(PacketList *list);

void alert_list_init(AlertList *list);
int  alert_list_add(AlertList *list, Alert a);
void alert_list_clear(AlertList *list);
void alert_list_free(AlertList *list);

/* Prints every packet sent or received by this IP. Returns how many were found. */
int search_by_ip(const PacketList *list, const char *ip);

/* ------------------------------------------------------------------ */
/*  Person 4 "Face"  -  display.c                                      */
/* ------------------------------------------------------------------ */
void print_packet(const Packet *p);
void show_packets(const PacketList *list);
void show_alerts(const AlertList *alerts);
void show_stats(const PacketList *packets, const AlertList *alerts);
int  save_report(const char *filename, const PacketList *packets, const AlertList *alerts);
void run_menu(PacketList *packets, AlertList *alerts);

#endif
