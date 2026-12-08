/*
 * netguard.h  -  shared definitions for the whole team.
 *
 * Every .c file includes this file, so everyone uses the
 * same Packet structure.
 */
#ifndef NETGUARD_H
#define NETGUARD_H

/* One network packet (one line of data/test1.txt). */
typedef struct {
    char src_ip[16];   /* who sent it,     e.g. "192.168.1.10" */
    char dst_ip[16];   /* who receives it, e.g. "10.0.0.5"     */
    int  src_port;     /* sender port,     e.g. 51000          */
    int  dst_port;     /* receiver port,   e.g. 80             */
    char protocol[4];  /* "TCP" or "UDP"                       */
    int  size;         /* size in bytes                        */
    int  syn;          /* 1 if the TCP SYN flag is set, else 0 */
} Packet;

#endif
