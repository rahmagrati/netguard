/*
 * capture.c  -  Person 1 "Eyes"
 *
 * Job: get packets into the program.
 *   - load_text_file : our own simple text format (easy to write by hand)
 *   - load_pcap_file : real files saved by Wireshark (.pcap and .pcapng)
 *   - save_pcap_file : write our packets as a .pcap that Wireshark can open
 *   - parse_frame    : turn raw network bytes into a Packet
 *                      (also used by live.c for live capture)
 *
 * How a real packet looks inside (each layer is wrapped in the one before):
 *
 *   [ Ethernet 14 bytes ][ IP 20+ bytes ][ TCP 20+ / UDP 8 / ICMP 8 ][ data ]
 *     MAC addresses        IP addresses     ports + flags
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../include/netguard.h"

/* ================================================================== */
/*  Flags as text                                                     */
/* ================================================================== */

void flags_to_text(int flags, char *out)
{
    out[0] = '\0';
    if (flags == 0) { strcpy(out, "-"); return; }
    if (flags & FLAG_SYN) strcat(out, "SYN+");
    if (flags & FLAG_ACK) strcat(out, "ACK+");
    if (flags & FLAG_FIN) strcat(out, "FIN+");
    if (flags & FLAG_RST) strcat(out, "RST+");
    if (flags & FLAG_PSH) strcat(out, "PSH+");
    if (flags & FLAG_URG) strcat(out, "URG+");
    out[strlen(out) - 1] = '\0';          /* remove the last '+' */
}

int text_to_flags(const char *text)
{
    int flags = 0;
    if (strcmp(text, "1") == 0) return FLAG_SYN;   /* old format: 1 = SYN */
    if (strstr(text, "SYN")) flags |= FLAG_SYN;
    if (strstr(text, "ACK")) flags |= FLAG_ACK;
    if (strstr(text, "FIN")) flags |= FLAG_FIN;
    if (strstr(text, "RST")) flags |= FLAG_RST;
    if (strstr(text, "PSH")) flags |= FLAG_PSH;
    if (strstr(text, "URG")) flags |= FLAG_URG;
    return flags;
}

/* ================================================================== */
/*  1. Text files                                                     */
/* ================================================================== */
/*
 * One packet per line:
 *     time src_ip dst_ip src_port dst_port protocol size flags
 *     0.25 192.168.1.10 10.0.0.5 51000 80 TCP 60 SYN
 * Lines starting with '#' and empty lines are skipped.
 */
int load_text_file(const char *filename, PacketList *list)
{
    FILE *file = fopen(filename, "r");
    if (file == NULL) {
        return -1;
    }

    char line[256];
    int  line_number = 0;
    int  loaded = 0;

    while (fgets(line, sizeof(line), file) != NULL) {
        line_number++;
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') {
            continue;
        }

        Packet p;
        char flags_text[32];
        /* sscanf cuts the line into 8 pieces. It returns how many it read. */
        int found = sscanf(line, "%lf %15s %15s %d %d %4s %d %31s",
                           &p.time, p.src_ip, p.dst_ip,
                           &p.src_port, &p.dst_port,
                           p.protocol, &p.size, flags_text);
        if (found != 8) {
            printf("  Warning: line %d is not a valid packet, skipped.\n", line_number);
            continue;
        }
        p.flags = (strcmp(p.protocol, "TCP") == 0) ? text_to_flags(flags_text) : 0;

        if (!packet_list_add(list, &p)) {
            printf("  Error: not enough memory.\n");
            break;
        }
        loaded++;
    }

    fclose(file);
    return loaded;
}

/* ================================================================== */
/*  2. Turning raw bytes into a Packet                                */
/* ================================================================== */

/* Network numbers are written "big end first". These read 2 bytes. */
static int read16_big(const unsigned char *b) { return (b[0] << 8) | b[1]; }

/* "linktype" says what the first layer is. The common ones: */
#define LINK_NULL      0     /* loopback (on Windows: the "Npcap Loopback" adapter) */
#define LINK_ETHERNET  1     /* normal cable and Wi-Fi                              */
#define LINK_RAW       101   /* starts directly with IP                             */
#define LINK_LOOP      108
#define LINK_LINUX_SLL 113   /* Linux "any" interface                               */
#define LINK_IPV4      228

int parse_frame(const unsigned char *data, int caplen, int wirelen,
                int linktype, double time, Packet *out)
{
    int offset;          /* where the IP part starts */

    /* --- Layer 1: find where IP starts --- */
    if (linktype == LINK_ETHERNET) {
        if (caplen < 14) return 0;
        int ethertype = read16_big(data + 12);
        offset = 14;
        while (ethertype == 0x8100 && caplen >= offset + 4) {   /* VLAN tag: skip it */
            ethertype = read16_big(data + offset + 2);
            offset += 4;
        }
        if (ethertype != 0x0800) return 0;        /* 0x0800 = IPv4. We skip IPv6, ARP... */
    }
    else if (linktype == LINK_NULL || linktype == LINK_LOOP) {
        if (caplen < 4) return 0;
        if (data[0] != 2 && data[3] != 2) return 0;  /* 2 = IPv4 */
        offset = 4;
    }
    else if (linktype == LINK_RAW || linktype == LINK_IPV4) {
        offset = 0;
    }
    else if (linktype == LINK_LINUX_SLL) {
        if (caplen < 16 || read16_big(data + 14) != 0x0800) return 0;
        offset = 16;
    }
    else {
        return 0;                                  /* unknown kind of link */
    }

    /* --- Layer 2: IP --- */
    const unsigned char *ip = data + offset;
    if (caplen < offset + 20) return 0;
    if ((ip[0] >> 4) != 4) return 0;              /* not IPv4 */
    int ip_header_len = (ip[0] & 0x0F) * 4;
    int protocol = ip[9];                          /* 6 = TCP, 17 = UDP, 1 = ICMP */

    memset(out, 0, sizeof(Packet));
    out->time = time;
    out->size = wirelen;
    sprintf(out->src_ip, "%d.%d.%d.%d", ip[12], ip[13], ip[14], ip[15]);
    sprintf(out->dst_ip, "%d.%d.%d.%d", ip[16], ip[17], ip[18], ip[19]);

    /* --- Layer 3: TCP / UDP / ICMP --- */
    const unsigned char *l4 = ip + ip_header_len;
    int available = caplen - offset - ip_header_len;    /* bytes left after IP */
    int fragment  = ((ip[6] & 0x1F) << 8) | ip[7];       /* not 0 = piece of a bigger packet */

    if (protocol == 6) {
        strcpy(out->protocol, "TCP");
        if (fragment == 0 && available >= 14) {
            out->src_port = read16_big(l4);
            out->dst_port = read16_big(l4 + 2);
            out->flags    = l4[13] & 0x3F;
        }
    } else if (protocol == 17) {
        strcpy(out->protocol, "UDP");
        if (fragment == 0 && available >= 4) {
            out->src_port = read16_big(l4);
            out->dst_port = read16_big(l4 + 2);
        }
    } else if (protocol == 1) {
        strcpy(out->protocol, "ICMP");
    } else {
        return 0;                                  /* other protocols: skip */
    }
    return 1;
}

/* ================================================================== */
/*  3. Wireshark files (.pcap and .pcapng)                            */
/* ================================================================== */

/* Reads a 4-byte number. 'swap' = 1 if the file was written with the
   bytes in the other order (made on a different kind of computer). */
static unsigned int read32(const unsigned char *b, int swap)
{
    if (swap) return ((unsigned) b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3];
    return ((unsigned) b[3] << 24) | (b[2] << 16) | (b[1] << 8) | b[0];
}
static unsigned int read16(const unsigned char *b, int swap)
{
    return swap ? ((b[0] << 8) | b[1]) : ((b[1] << 8) | b[0]);
}

#define MAX_FRAME 262144
static unsigned char frame[MAX_FRAME];   /* room for one packet / one block */

/* ---- .pcap: [24-byte file header] then [16-byte header + packet] again and again ---- */
static int load_classic_pcap(FILE *file, const unsigned char *magic_bytes, PacketList *list)
{
    unsigned char header[24];
    unsigned int magic = read32(magic_bytes, 0);
    int swap, nano;

    if      (magic == 0xA1B2C3D4) { swap = 0; nano = 0; }
    else if (magic == 0xD4C3B2A1) { swap = 1; nano = 0; }
    else if (magic == 0xA1B23C4D) { swap = 0; nano = 1; }   /* nanosecond times */
    else if (magic == 0x4D3CB2A1) { swap = 1; nano = 1; }
    else return -1;

    memcpy(header, magic_bytes, 4);
    if (fread(header + 4, 1, 20, file) != 20) return -1;
    int linktype = (int) read32(header + 20, swap);

    int loaded = 0;
    double first_time = -1;
    unsigned char rec[16];

    while (fread(rec, 1, 16, file) == 16) {
        unsigned int sec     = read32(rec, swap);
        unsigned int frac    = read32(rec + 4, swap);
        unsigned int caplen  = read32(rec + 8, swap);   /* bytes saved in the file */
        unsigned int wirelen = read32(rec + 12, swap);  /* real size on the network */

        if (caplen > MAX_FRAME) break;                  /* broken file */
        if (fread(frame, 1, caplen, file) != caplen) break;

        double t = sec + frac / (nano ? 1e9 : 1e6);
        if (first_time < 0) first_time = t;

        Packet p;
        if (parse_frame(frame, (int) caplen, (int) wirelen, linktype, t - first_time, &p)) {
            if (!packet_list_add(list, &p)) break;
            loaded++;
        }
    }
    return loaded;
}

/* ---- .pcapng: a list of "blocks". We need 3 kinds of block:
        type 1 = interface (gives the linktype), type 6 and 3 = a packet ---- */
static int load_pcapng(FILE *file, const unsigned char *first4, PacketList *list)
{
    int    linktypes[16] = {0};
    double resolution[16];          /* time unit of each interface (default: microsecond) */
    int    iface_count = 0;
    int    swap = 0;
    int    loaded = 0;
    double first_time = -1, last_time = 0;
    unsigned char head[8];

    memcpy(head, first4, 4);
    if (fread(head + 4, 1, 4, file) != 4) return -1;

    while (1) {
        unsigned int type = read32(head, swap);
        unsigned int block_len;

        if (type == 0x0A0D0D0A) {                    /* Section Header: tells the byte order */
            unsigned char bom[4];
            if (fread(bom, 1, 4, file) != 4) break;
            swap = (read32(bom, 0) != 0x1A2B3C4D);
            block_len = read32(head + 4, swap);
            if (block_len < 16 || block_len - 8 > MAX_FRAME) break;
            memcpy(frame, bom, 4);
            if (fread(frame + 4, 1, block_len - 12, file) != block_len - 12) break;
            iface_count = 0;                         /* new section = new interfaces */
        } else {
            block_len = read32(head + 4, swap);
            if (block_len < 12 || block_len - 8 > MAX_FRAME) break;
            if (fread(frame, 1, block_len - 8, file) != block_len - 8) break;
        }
        /* A block = [type 4][length 4][body][length again 4]. We read the body and
           the last length into frame. body_len = only the body. */
        int body_len = (int) block_len - 12;

        if (type == 1 && body_len >= 8 && iface_count < 16) {          /* Interface */
            linktypes[iface_count]  = (int) read16(frame, swap);
            resolution[iface_count] = 1e-6;
            /* look for the option "if_tsresol" (code 9) that changes the time unit */
            int pos = 8;
            while (pos + 4 <= body_len) {
                int code = (int) read16(frame + pos, swap);
                int len  = (int) read16(frame + pos + 2, swap);
                if (code == 0) break;
                if (code == 9 && len >= 1) {
                    int v = frame[pos + 4];
                    double r = 1.0;
                    for (int k = 0; k < (v & 0x7F); k++) r /= (v & 0x80) ? 2.0 : 10.0;
                    resolution[iface_count] = r;
                }
                pos += 4 + ((len + 3) / 4) * 4;
            }
            iface_count++;
        }
        else if (type == 6 && body_len >= 20) {                          /* Enhanced Packet */
            unsigned int iface   = read32(frame, swap);
            unsigned int high    = read32(frame + 4, swap);
            unsigned int low     = read32(frame + 8, swap);
            unsigned int caplen  = read32(frame + 12, swap);
            unsigned int wirelen = read32(frame + 16, swap);
            if (iface < (unsigned) iface_count && caplen <= (unsigned) body_len - 20) {
                double t = (((unsigned long long) high << 32) | low) * resolution[iface];
                if (first_time < 0) first_time = t;
                last_time = t - first_time;
                Packet p;
                if (parse_frame(frame + 20, (int) caplen, (int) wirelen,
                                linktypes[iface], last_time, &p)) {
                    if (!packet_list_add(list, &p)) break;
                    loaded++;
                }
            }
        }
        else if (type == 3 && body_len >= 4 && iface_count > 0) {        /* Simple Packet (no time) */
            unsigned int wirelen = read32(frame, swap);
            int caplen = body_len - 4;
            if ((int) wirelen < caplen) caplen = (int) wirelen;
            Packet p;
            if (parse_frame(frame + 4, caplen, (int) wirelen, linktypes[0], last_time, &p)) {
                if (!packet_list_add(list, &p)) break;
                loaded++;
            }
        }
        /* other block types (statistics, names...) are simply ignored */

        if (fread(head, 1, 8, file) != 8) break;   /* next block */
    }
    return loaded;
}

int load_pcap_file(const char *filename, PacketList *list)
{
    FILE *file = fopen(filename, "rb");      /* "rb" = read bytes, not text */
    if (file == NULL) {
        return -1;
    }

    unsigned char first4[4];
    int result = -1;
    if (fread(first4, 1, 4, file) == 4) {
        if (read32(first4, 0) == 0x0A0D0D0A) {
            result = load_pcapng(file, first4, list);
        } else {
            result = load_classic_pcap(file, first4, list);
        }
    }
    fclose(file);
    return result;
}

/* ================================================================== */
/*  4. Saving our packets as a .pcap file                             */
/* ================================================================== */

static void write32(FILE *f, unsigned int v)
{
    unsigned char b[4] = { v & 0xFF, (v >> 8) & 0xFF, (v >> 16) & 0xFF, (v >> 24) & 0xFF };
    fwrite(b, 1, 4, f);
}
static void put16_big(unsigned char *b, int v) { b[0] = (v >> 8) & 0xFF; b[1] = v & 0xFF; }

/* The IP "checksum": a small sum that lets the receiver detect errors. */
static int checksum(const unsigned char *b, int len)
{
    unsigned long sum = 0;
    for (int i = 0; i + 1 < len; i += 2) sum += (b[i] << 8) | b[i + 1];
    if (len & 1) sum += b[len - 1] << 8;
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return (int) (~sum & 0xFFFF);
}

int save_pcap_file(const char *filename, const PacketList *list)
{
    FILE *f = fopen(filename, "wb");
    if (f == NULL) return 0;

    /* file header: magic, version 2.4, time zone, accuracy, max size, linktype Ethernet */
    write32(f, 0xA1B2C3D4);
    write32(f, 0x00040002);
    write32(f, 0); write32(f, 0);
    write32(f, 65535);
    write32(f, LINK_ETHERNET);

    for (int i = 0; i < list->count; i++) {
        const Packet *p = &list->items[i];
        int l4_len = strcmp(p->protocol, "TCP") == 0 ? 20 : 8;
        int min_size = 14 + 20 + l4_len;
        int size = p->size < min_size ? min_size : p->size;
        if (size > 1514) size = 1514;

        memset(frame, 0, size);
        /* Ethernet: made-up MAC addresses, type IPv4 */
        unsigned char dst_mac[6] = {0x02, 0, 0, 0, 0, 0x02}, src_mac[6] = {0x02, 0, 0, 0, 0, 0x01};
        memcpy(frame, dst_mac, 6);
        memcpy(frame + 6, src_mac, 6);
        put16_big(frame + 12, 0x0800);

        /* IP header */
        unsigned char *ip = frame + 14;
        int a, b, c, d;
        ip[0] = 0x45;                               /* IPv4, header = 5 x 4 = 20 bytes */
        put16_big(ip + 2, size - 14);               /* total length */
        ip[8] = 64;                                 /* time to live */
        ip[9] = strcmp(p->protocol, "TCP") == 0 ? 6 : strcmp(p->protocol, "UDP") == 0 ? 17 : 1;
        sscanf(p->src_ip, "%d.%d.%d.%d", &a, &b, &c, &d);
        ip[12] = a; ip[13] = b; ip[14] = c; ip[15] = d;
        sscanf(p->dst_ip, "%d.%d.%d.%d", &a, &b, &c, &d);
        ip[16] = a; ip[17] = b; ip[18] = c; ip[19] = d;
        put16_big(ip + 10, checksum(ip, 20));

        /* TCP / UDP / ICMP header */
        unsigned char *l4 = ip + 20;
        if (ip[9] == 6) {
            put16_big(l4, p->src_port);
            put16_big(l4 + 2, p->dst_port);
            l4[12] = 0x50;                          /* header = 20 bytes */
            l4[13] = p->flags & 0x3F;
            put16_big(l4 + 14, 64240);              /* window */
        } else if (ip[9] == 17) {
            put16_big(l4, p->src_port);
            put16_big(l4 + 2, p->dst_port);
            put16_big(l4 + 4, size - 14 - 20);
        } else {
            l4[0] = 8;                              /* ICMP echo request = "ping" */
            put16_big(l4 + 2, checksum(l4, size - 14 - 20));
        }

        /* packet header: time (seconds + microseconds), saved size, real size */
        long long micro = (long long) (p->time * 1e6 + 0.5);   /* rounded */
        write32(f, (unsigned int) (micro / 1000000));
        write32(f, (unsigned int) (micro % 1000000));
        write32(f, size);
        write32(f, size);
        fwrite(frame, 1, size, f);
    }

    fclose(f);
    return 1;
}
