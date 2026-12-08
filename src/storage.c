/*
 * storage.c  -  Person 3 "Memory"
 *
 * Job: keep the packets and the alerts, and search in them.
 *
 * We use a "growing array": we start with room for 16 items.
 * When it is full, we ask for twice as much room with realloc.
 * This way we can store as many packets as the file has.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../include/netguard.h"

/* ---------------------------- Packets ---------------------------- */

void packet_list_init(PacketList *list)
{
    list->items = NULL;      /* no memory yet */
    list->count = 0;
    list->capacity = 0;
}

int packet_list_add(PacketList *list, Packet p)
{
    if (list->count == list->capacity) {               /* full? make it bigger */
        int new_capacity = (list->capacity == 0) ? 16 : list->capacity * 2;
        Packet *bigger = realloc(list->items, new_capacity * sizeof(Packet));
        if (bigger == NULL) {
            return 0;                                  /* no more memory */
        }
        list->items = bigger;
        list->capacity = new_capacity;
    }
    list->items[list->count] = p;                      /* put it at the end */
    list->count++;
    return 1;
}

void packet_list_clear(PacketList *list)
{
    list->count = 0;          /* keep the memory, just forget the packets */
}

void packet_list_free(PacketList *list)
{
    free(list->items);
    packet_list_init(list);
}

/* ---------------------------- Alerts ----------------------------- */

void alert_list_init(AlertList *list)
{
    list->items = NULL;
    list->count = 0;
    list->capacity = 0;
}

int alert_list_add(AlertList *list, Alert a)
{
    if (list->count == list->capacity) {
        int new_capacity = (list->capacity == 0) ? 8 : list->capacity * 2;
        Alert *bigger = realloc(list->items, new_capacity * sizeof(Alert));
        if (bigger == NULL) {
            return 0;
        }
        list->items = bigger;
        list->capacity = new_capacity;
    }
    list->items[list->count] = a;
    list->count++;
    return 1;
}

void alert_list_clear(AlertList *list)
{
    list->count = 0;
}

void alert_list_free(AlertList *list)
{
    free(list->items);
    alert_list_init(list);
}

/* ---------------------------- Search ----------------------------- */

int search_by_ip(const PacketList *list, const char *ip)
{
    int found = 0;
    for (int i = 0; i < list->count; i++) {
        const Packet *p = &list->items[i];
        /* strcmp returns 0 when the two texts are the same */
        if (strcmp(p->src_ip, ip) == 0 || strcmp(p->dst_ip, ip) == 0) {
            print_packet(p);
            found++;
        }
    }
    return found;
}
