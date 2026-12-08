/*
 * capture.c  -  Person 1 "Eyes"
 *
 * Job: read packets. For now we read them from a text file.
 * Later we can read them live from the network with libpcap.
 *
 * Each line of the file is one packet:
 *     src_ip dst_ip src_port dst_port protocol size syn
 *     192.168.1.10 10.0.0.5 51000 80 TCP 60 1
 * Lines that start with '#' and empty lines are skipped.
 */
#include <stdio.h>
#include <string.h>
#include "../include/netguard.h"

int load_packets(const char *filename, PacketList *list)
{
    FILE *file = fopen(filename, "r");
    if (file == NULL) {
        return -1;                       /* file not found */
    }

    char line[256];                      /* one line of the file */
    int  line_number = 0;
    int  loaded = 0;

    /* fgets reads one line at a time, until the end of the file */
    while (fgets(line, sizeof(line), file) != NULL) {
        line_number++;

        /* skip comments and empty lines */
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') {
            continue;
        }

        Packet p;
        /* sscanf cuts the line into 7 pieces and puts them in p.
           It returns how many pieces it managed to read. */
        int found = sscanf(line, "%15s %15s %d %d %3s %d %d",
                           p.src_ip, p.dst_ip,
                           &p.src_port, &p.dst_port,
                           p.protocol, &p.size, &p.syn);

        if (found != 7) {
            printf("  Warning: line %d is not a valid packet, skipped.\n", line_number);
            continue;
        }

        if (!packet_list_add(list, p)) {
            printf("  Error: not enough memory.\n");
            break;
        }
        loaded++;
    }

    fclose(file);
    return loaded;
}
