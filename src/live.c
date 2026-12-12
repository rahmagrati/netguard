/*
 * live.c  -  Person 1 "Eyes" (part 2)
 *
 * Job: watch the network card LIVE, like Wireshark does.
 *
 * We use the library "libpcap" (called "Npcap" on Windows, it comes with
 * Wireshark). Instead of linking it when we compile, we open it while the
 * program runs. Why? So that the simple gcc command still works on every
 * computer, even one without Npcap. Only the live capture needs it.
 *
 *   Windows : C:\Windows\System32\Npcap\wpcap.dll  (install Wireshark or Npcap)
 *   Linux   : libpcap.so.1                          (sudo apt install libpcap0.8)
 */
#include <stdio.h>
#include <string.h>
#include <time.h>
#include "../include/netguard.h"

#ifdef _WIN32
#include <windows.h>
typedef struct { long tv_sec; long tv_usec; } pcap_time;   /* how Npcap stores time */
#else
#include <dlfcn.h>
#include <sys/time.h>
typedef struct timeval pcap_time;
#endif

/* The few libpcap structures we need (copied from pcap.h). */
struct pcap_pkthdr {
    pcap_time    ts;       /* when the packet arrived     */
    unsigned int caplen;   /* bytes we received           */
    unsigned int len;      /* real size of the packet     */
};
struct pcap_if {
    struct pcap_if *next;
    char           *name;
    char           *description;
    void           *addresses;
    unsigned int    flags;
};
typedef void pcap_t;       /* we never look inside it, we only pass it around */

/* Pointers to the libpcap functions, filled by load_library(). */
static int     (*p_findalldevs)(struct pcap_if **, char *);
static void    (*p_freealldevs)(struct pcap_if *);
static pcap_t *(*p_open_live)(const char *, int, int, int, char *);
static int     (*p_next_ex)(pcap_t *, struct pcap_pkthdr **, const unsigned char **);
static int     (*p_datalink)(pcap_t *);
static void    (*p_close)(pcap_t *);

static int library_loaded = 0;

/* Opens the libpcap library and finds its functions. Returns 1 if ok. */
static int load_library(void)
{
    if (library_loaded) return 1;
#ifdef _WIN32
    SetDllDirectoryA("C:\\Windows\\System32\\Npcap");   /* where Npcap lives */
    HMODULE lib = LoadLibraryA("wpcap.dll");
    if (lib == NULL) return 0;
    #define FIND(name) (void *) GetProcAddress(lib, name)
#else
    void *lib = dlopen("libpcap.so.1", RTLD_NOW);
    if (lib == NULL) lib = dlopen("libpcap.so", RTLD_NOW);
    if (lib == NULL) lib = dlopen("libpcap.dylib", RTLD_NOW);
    if (lib == NULL) return 0;
    #define FIND(name) dlsym(lib, name)
#endif
    *(void **) &p_findalldevs = FIND("pcap_findalldevs");
    *(void **) &p_freealldevs = FIND("pcap_freealldevs");
    *(void **) &p_open_live   = FIND("pcap_open_live");
    *(void **) &p_next_ex     = FIND("pcap_next_ex");
    *(void **) &p_datalink    = FIND("pcap_datalink");
    *(void **) &p_close       = FIND("pcap_close");
    if (!p_findalldevs || !p_freealldevs || !p_open_live || !p_next_ex || !p_datalink || !p_close) {
        return 0;
    }
    library_loaded = 1;
    return 1;
}

static void print_missing_library(void)
{
    printf("  Live capture needs Npcap (Windows) or libpcap (Linux).\n");
    printf("  Windows: install Wireshark (it installs Npcap), or get Npcap from https://npcap.com\n");
    printf("  Linux:   sudo apt install libpcap0.8\n");
}

int live_list_interfaces(void)
{
    if (!load_library()) {
        print_missing_library();
        return -1;
    }

    struct pcap_if *all, *dev;
    char error[256];
    if (p_findalldevs(&all, error) == -1) {
        printf("  Could not list the network cards: %s\n", error);
        return -1;
    }

    int n = 0;
    for (dev = all; dev != NULL; dev = dev->next) {
        n++;
        printf("  %2d. %s\n", n, dev->description ? dev->description : dev->name);
    }
    p_freealldevs(all);

    if (n == 0) {
        printf("  No network card found. Try running NETGUARD as administrator (or with sudo).\n");
    }
    return n;
}

/* Same as live_list_interfaces, but writes the names in 'names' instead of
   printing them (used by the window app). Returns how many, or -1. */
int live_get_interfaces(char names[][128], int max)
{
    if (!load_library()) return -1;
    struct pcap_if *all, *dev;
    char error[256];
    if (p_findalldevs(&all, error) == -1) return -1;
    int n = 0;
    for (dev = all; dev != NULL && n < max; dev = dev->next) {
        const char *text = dev->description ? dev->description : dev->name;
        strncpy(names[n], text, 127);
        names[n][127] = '\0';
        n++;
    }
    p_freealldevs(all);
    return n;
}

int live_capture(App *app, int interface_number, int seconds)
{
    if (!load_library()) {
        print_missing_library();
        return -1;
    }

    /* 1. find the network card number 'interface_number' */
    struct pcap_if *all, *dev;
    char error[256];
    if (p_findalldevs(&all, error) == -1) {
        printf("  Could not list the network cards: %s\n", error);
        return -1;
    }
    int n = 1;
    for (dev = all; dev != NULL && n < interface_number; dev = dev->next) n++;
    if (dev == NULL) {
        printf("  There is no card number %d.\n", interface_number);
        p_freealldevs(all);
        return -1;
    }

    /* 2. open it: max 65536 bytes per packet, promiscuous mode, wait max 500 ms */
    pcap_t *handle = p_open_live(dev->name, 65536, 1, 500, error);
    p_freealldevs(all);
    if (handle == NULL) {
        printf("  Could not open the card: %s\n", error);
        printf("  Tip: try running NETGUARD as administrator (or with sudo).\n");
        return -1;
    }
    int linktype = p_datalink(handle);

    /* 3. read packets until the time is over */
    printf("  Watching the network for %d seconds... (open a website to make traffic)\n", seconds);
    time_t start = time(NULL);
    double first_time = -1;
    int captured = 0;

    while (time(NULL) - start < seconds) {
        struct pcap_pkthdr *header;
        const unsigned char *data;
        int r = p_next_ex(handle, &header, &data);   /* 1 = packet, 0 = nothing yet */
        if (r < 0) break;
        if (r == 0) continue;

        double t = header->ts.tv_sec + header->ts.tv_usec / 1e6;
        if (first_time < 0) first_time = t;

        Packet p;
        if (!parse_frame(data, (int) header->caplen, (int) header->len, linktype, t - first_time, &p)) {
            continue;                                 /* not IPv4 TCP/UDP/ICMP */
        }
        if (!packet_list_add(&app->packets, &p)) break;
        captured++;

        /* The Brain checks every packet right away, and we show new alerts at once. */
        Alert *a = detect_packet(&p, &app->config, &app->alerts);
        if (a != NULL) {
            print_alert(stdout, a);
        }
        if (captured % 100 == 0) {
            printf("  ... %d packets\n", captured);
        }
    }

    p_close(handle);
    return captured;
}
