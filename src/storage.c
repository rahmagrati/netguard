/*
 * storage.c  -  Person 3 "Memory"
 *
 * Job: keep the packets and the alerts.
 *
 * Packets -> a GROWING ARRAY (dynamic array).
 *   We start with room for 64 packets. When it is full, we ask for twice
 *   as much room with realloc. So we can store as many packets as we want,
 *   and still reach packet number i instantly with items[i].
 *
 * Alerts -> a LINKED LIST.
 *   Each alert is a small box created with malloc, and each box points to
 *   the next one. Adding at the end is easy, and an alert never moves in
 *   memory, so the Brain can keep a pointer to it and update it later.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../include/netguard.h"

/* ============================ Packets ============================ */

void packet_list_init(PacketList *list)
{
    list->items = NULL;      /* no memory yet */
    list->count = 0;
    list->capacity = 0;
}

int packet_list_add(PacketList *list, const Packet *p)
{
    if (list->count == list->capacity) {                 /* full? make it bigger */
        int new_capacity = (list->capacity == 0) ? 64 : list->capacity * 2;
        Packet *bigger = realloc(list->items, new_capacity * sizeof(Packet));
        if (bigger == NULL) {
            return 0;                                    /* no more memory */
        }
        list->items = bigger;
        list->capacity = new_capacity;
    }
    list->items[list->count] = *p;                       /* copy it at the end */
    list->count++;
    return 1;
}

void packet_list_clear(PacketList *list)
{
    list->count = 0;           /* keep the memory, just forget the packets */
}

void packet_list_free(PacketList *list)
{
    free(list->items);
    packet_list_init(list);
}

/* ============================ Alerts ============================= */

void alert_list_init(AlertList *list)
{
    list->head = NULL;
    list->tail = NULL;
    list->count = 0;
}

Alert *alert_list_add(AlertList *list, const Alert *a)
{
    Alert *box = malloc(sizeof(Alert));   /* a new box for this alert */
    if (box == NULL) {
        return NULL;
    }
    *box = *a;                            /* copy the alert into the box */
    box->next = NULL;                     /* it is the last one */

    if (list->head == NULL) {             /* empty list: it is also the first */
        list->head = box;
    } else {
        list->tail->next = box;           /* hook it after the old last one */
    }
    list->tail = box;
    list->count++;
    return box;
}

void alert_list_clear(AlertList *list)
{
    Alert *current = list->head;
    while (current != NULL) {
        Alert *next = current->next;      /* remember the next one BEFORE freeing */
        free(current);
        current = next;
    }
    alert_list_init(list);
}
