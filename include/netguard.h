/*
 * netguard.h  -  shared definitions for the whole team.
 *
 * Every .c file includes this file. It contains:
 *   1. the structures everyone uses (Packet, Alert, lists, settings...)
 *   2. the list of every function, grouped by person
 *
 * Read this file first: it is the "map" of the whole project.
 */
#ifndef NETGUARD_H
#define NETGUARD_H

#include <stdio.h>

/* ================================================================== */
/*  1. THE DATA                                                       */
/* ================================================================== */

/* TCP flags. A TCP packet can have several flags at the same time,
   so we store them as bits inside one int:  flags = FLAG_SYN | FLAG_ACK  */
#define FLAG_FIN  0x01   /* "I am done"                       */
#define FLAG_SYN  0x02   /* "hello, let's connect"            */
#define FLAG_RST  0x04   /* "stop, connection refused"        */
#define FLAG_PSH  0x08   /* "deliver this data now"           */
#define FLAG_ACK  0x10   /* "I received your packet"          */
#define FLAG_URG  0x20   /* "urgent data"                     */

/* One network packet. */
typedef struct {
    double time;        /* seconds since the first packet, e.g. 2.5      */
    char   src_ip[16];  /* who sent it,     e.g. "192.168.1.10"          */
    char   dst_ip[16];  /* who receives it, e.g. "10.0.0.5"              */
    int    src_port;    /* sender port   (0 for ICMP)                    */
    int    dst_port;    /* receiver port (0 for ICMP)                    */
    char   protocol[5]; /* "TCP", "UDP" or "ICMP"                        */
    int    size;        /* size in bytes                                 */
    int    flags;       /* TCP flags (see FLAG_... above), 0 if not TCP  */
} Packet;

/* How serious an alert is. */
typedef enum {
    SEV_LOW    = 1,
    SEV_MEDIUM = 2,
    SEV_HIGH   = 3
} Severity;

/* One alert. Alerts are kept in a LINKED LIST: each alert points to the next. */
typedef struct Alert {
    double        time;        /* when it started (seconds)                  */
    char          type[16];    /* "PORT SCAN", "SYN FLOOD", ...              */
    char          src_ip[16];  /* the suspicious computer                    */
    char          dst_ip[16];  /* the victim (the last one we saw)           */
    int           count;       /* how many ports / packets we counted        */
    Severity      severity;    /* LOW, MEDIUM or HIGH                        */
    struct Alert *next;        /* the next alert in the list (NULL = last)   */
} Alert;

/* The linked list of alerts. */
typedef struct {
    Alert *head;     /* first alert            */
    Alert *tail;     /* last alert (to add fast at the end) */
    int    count;    /* how many alerts        */
} AlertList;

/* A list of packets that grows when it is full (a "dynamic array"). */
typedef struct {
    Packet *items;     /* the packets                    */
    int     count;     /* how many packets are stored    */
    int     capacity;  /* how many packets fit right now */
} PacketList;

/* The settings the user can change (menu "Settings"). */
typedef struct {
    double window;            /* time window in seconds, e.g. 5              */
    int    port_scan_limit;   /* more than this many ports in the window     */
    int    syn_flood_limit;   /* more than this many SYN in the window       */
    int    udp_flood_limit;   /* more than this many UDP in the window       */
    int    icmp_flood_limit;  /* more than this many ICMP (ping) in window   */
} Config;

/* ---- Hash table (Memory): finds all packets of one IP very fast ---- */

/* One box of the hash table: one source IP and the positions of its packets. */
typedef struct IpEntry {
    char            ip[16];
    int            *indexes;    /* positions of this IP's packets in the PacketList */
    int             count;
    int             capacity;
    struct IpEntry *next;       /* other IPs that landed in the same bucket */
} IpEntry;

#define HASH_SIZE 1031          /* number of buckets (a prime number spreads IPs well) */

typedef struct {
    IpEntry *buckets[HASH_SIZE];
    int      ip_count;          /* how many different IPs */
} HashTable;

/* Everything the search needs, rebuilt after each load. */
typedef struct {
    int      *sorted;   /* packet positions sorted by source IP (for binary search) */
    int       count;
    HashTable table;    /* source IP -> its packets (for hash search)              */
} SearchIndex;

/* The whole application in one box, so functions need only one argument. */
typedef struct {
    PacketList  packets;
    AlertList   alerts;
    Config      config;
    SearchIndex index;
} App;

/* ================================================================== */
/*  2. THE FUNCTIONS                                                  */
/* ================================================================== */

/* ---------------- Person 1 "Eyes" - capture.c ---------------- */
/* Each loader ADDS packets to the list and returns how many it read
   (or -1 if the file can't be opened / is not the right kind). */
int  load_text_file(const char *filename, PacketList *list);
int  load_pcap_file(const char *filename, PacketList *list);   /* .pcap and .pcapng */
int  save_pcap_file(const char *filename, const PacketList *list);
/* Turns raw bytes from the network into a Packet. Returns 1 if ok, 0 if we skip it. */
int  parse_frame(const unsigned char *data, int caplen, int wirelen,
                 int linktype, double time, Packet *out);
void flags_to_text(int flags, char *out);    /* FLAG_SYN|FLAG_ACK -> "SYN+ACK" */
int  text_to_flags(const char *text);         /* "SYN+ACK" -> FLAG_SYN|FLAG_ACK */

/* ---------------- Person 1 "Eyes" - live.c ---------------- */
int  live_list_interfaces(void);              /* prints them, returns how many (-1 = no Npcap) */
int  live_capture(App *app, int interface_number, int seconds);
int  live_get_interfaces(char names[][128], int max);   /* for the window app */

/* ---------------- Person 2 "Brain" - detection.c ---------------- */
void   config_default(Config *cfg);
void   detect_reset(AlertList *alerts);       /* forget everything (also clears alerts) */
Alert *detect_packet(const Packet *p, const Config *cfg, AlertList *alerts); /* new alert or NULL */
int    detect_all(const PacketList *packets, const Config *cfg, AlertList *alerts);
const char *severity_name(Severity s);

/* ---------------- Person 2 "Brain" - simulation.c ---------------- */
int  simulate_traffic(PacketList *list, int seconds, int with_attacks);

/* ---------------- Person 3 "Memory" - storage.c ---------------- */
void   packet_list_init(PacketList *list);
int    packet_list_add(PacketList *list, const Packet *p);   /* 1 = ok, 0 = no memory */
void   packet_list_clear(PacketList *list);
void   packet_list_free(PacketList *list);

void   alert_list_init(AlertList *list);
Alert *alert_list_add(AlertList *list, const Alert *a);      /* returns the stored copy */
void   alert_list_clear(AlertList *list);

/* ---------------- Person 3 "Memory" - search.c ---------------- */
void     index_init(SearchIndex *idx);
void     index_build(SearchIndex *idx, const PacketList *list);
void     index_free(SearchIndex *idx);
IpEntry *hash_find(const HashTable *table, const char *ip);
/* The 3 ways to find the packets SENT by one IP. They all return the count
   and, if 'results' is not NULL, write the positions of the packets in it. */
int  search_sequential(const PacketList *list, const char *ip, int *results);
int  search_binary(const PacketList *list, const SearchIndex *idx, const char *ip, int *results);
int  search_hash(const SearchIndex *idx, const char *ip, int *results);
int  search_by_port(const PacketList *list, int port, int *results);
int  search_by_protocol(const PacketList *list, const char *protocol, int *results);

/* ---------------- Person 4 "Face" - stats.c ---------------- */
void print_stats(FILE *out, const App *app);
int  save_report(const char *filename, const App *app);

/* ---------------- Person 4 "Face" - display.c ---------------- */
void print_packet(FILE *out, const Packet *p);
void print_alert(FILE *out, const Alert *a);
void run_menu(App *app);

#endif
