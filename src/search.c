/*
 * search.c  -  Person 3 "Memory" (part 2)
 *
 * Job: find packets quickly. We search the packets SENT by one IP
 * in 3 different ways, to compare them:
 *
 * 1. SEQUENTIAL search: look at every packet, one by one.
 *    Simple, but slow when there are many packets.       Time ~ n
 *
 * 2. BINARY search: first SORT the packets by IP (once). Then, like in a
 *    dictionary, open in the middle, and keep only the half where the IP
 *    can be. Each step cuts the list in two.               Time ~ log2(n)
 *
 * 3. HASH TABLE: a function turns the IP into a box number (0 to 1030).
 *    We go straight to that box, where the IP's packets are listed.
 *                                                          Time ~ 1
 *
 * Example with 1 000 000 packets: sequential = 1 000 000 steps,
 * binary = about 20 steps, hash = about 1 step.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../include/netguard.h"

/* ======================== 1. Sequential ========================= */

int search_sequential(const PacketList *list, const char *ip, int *results)
{
    int found = 0;
    for (int i = 0; i < list->count; i++) {
        if (strcmp(list->items[i].src_ip, ip) == 0) {   /* 0 = same text */
            if (results) results[found] = i;
            found++;
        }
    }
    return found;
}

int search_by_port(const PacketList *list, int port, int *results)
{
    int found = 0;
    for (int i = 0; i < list->count; i++) {
        if (list->items[i].src_port == port || list->items[i].dst_port == port) {
            if (results) results[found] = i;
            found++;
        }
    }
    return found;
}

int search_by_protocol(const PacketList *list, const char *protocol, int *results)
{
    int found = 0;
    for (int i = 0; i < list->count; i++) {
        if (strcmp(list->items[i].protocol, protocol) == 0) {
            if (results) results[found] = i;
            found++;
        }
    }
    return found;
}

/* ======================== 2. Binary ============================= */

/* qsort needs a compare function with only 2 arguments, so we keep
   the packet list in a variable that the function can see. */
static const PacketList *list_to_sort;

static int compare_by_ip(const void *a, const void *b)
{
    int ia = *(const int *) a;
    int ib = *(const int *) b;
    int c = strcmp(list_to_sort->items[ia].src_ip, list_to_sort->items[ib].src_ip);
    if (c != 0) return c;
    return ia - ib;                 /* same IP: keep the time order */
}

int search_binary(const PacketList *list, const SearchIndex *idx, const char *ip, int *results)
{
    int low = 0, high = idx->count - 1;
    int first = -1;

    /* find the FIRST position where this IP appears */
    while (low <= high) {
        int middle = (low + high) / 2;
        int c = strcmp(list->items[idx->sorted[middle]].src_ip, ip);
        if (c < 0) {
            low = middle + 1;           /* the IP is in the right half */
        } else {
            if (c == 0) first = middle; /* found one, but maybe there are others before */
            high = middle - 1;          /* keep looking in the left half */
        }
    }
    if (first < 0) return 0;

    /* all packets of this IP are next to each other in the sorted list */
    int found = 0;
    for (int k = first; k < idx->count && strcmp(list->items[idx->sorted[k]].src_ip, ip) == 0; k++) {
        if (results) results[found] = idx->sorted[k];
        found++;
    }
    return found;
}

/* ======================== 3. Hash table ========================= */

/* Turns an IP text into a box number between 0 and HASH_SIZE - 1.
   (This is the classic "djb2" hash: multiply by 33 and add each letter.) */
static unsigned int hash_ip(const char *ip)
{
    unsigned int h = 5381;
    while (*ip) {
        h = h * 33 + (unsigned char) *ip;
        ip++;
    }
    return h % HASH_SIZE;
}

IpEntry *hash_find(const HashTable *table, const char *ip)
{
    IpEntry *e = table->buckets[hash_ip(ip)];
    while (e != NULL && strcmp(e->ip, ip) != 0) {
        e = e->next;                 /* several IPs can share a box: walk the chain */
    }
    return e;
}

static void hash_add(HashTable *table, const char *ip, int position)
{
    IpEntry *e = hash_find(table, ip);
    if (e == NULL) {                 /* first packet of this IP: make a new entry */
        e = calloc(1, sizeof(IpEntry));
        if (e == NULL) return;
        strcpy(e->ip, ip);
        unsigned int box = hash_ip(ip);
        e->next = table->buckets[box];   /* put it at the front of the chain */
        table->buckets[box] = e;
        table->ip_count++;
    }
    if (e->count == e->capacity) {   /* growing array again */
        int new_capacity = e->capacity == 0 ? 8 : e->capacity * 2;
        int *bigger = realloc(e->indexes, new_capacity * sizeof(int));
        if (bigger == NULL) return;
        e->indexes = bigger;
        e->capacity = new_capacity;
    }
    e->indexes[e->count++] = position;
}

int search_hash(const SearchIndex *idx, const char *ip, int *results)
{
    IpEntry *e = hash_find(&idx->table, ip);
    if (e == NULL) return 0;
    if (results) memcpy(results, e->indexes, e->count * sizeof(int));
    return e->count;
}

/* ======================== The index ============================= */

void index_init(SearchIndex *idx)
{
    memset(idx, 0, sizeof(SearchIndex));
}

void index_free(SearchIndex *idx)
{
    for (int b = 0; b < HASH_SIZE; b++) {
        IpEntry *e = idx->table.buckets[b];
        while (e != NULL) {
            IpEntry *next = e->next;
            free(e->indexes);
            free(e);
            e = next;
        }
    }
    free(idx->sorted);
    index_init(idx);
}

void index_build(SearchIndex *idx, const PacketList *list)
{
    index_free(idx);                         /* forget the old index */

    /* for binary search: positions 0, 1, 2... sorted by IP */
    idx->count = list->count;
    if (list->count > 0) {
        idx->sorted = malloc(list->count * sizeof(int));
        if (idx->sorted == NULL) { idx->count = 0; return; }
        for (int i = 0; i < list->count; i++) idx->sorted[i] = i;
        list_to_sort = list;
        qsort(idx->sorted, list->count, sizeof(int), compare_by_ip);
    }

    /* for the hash table: put every packet in the box of its IP */
    for (int i = 0; i < list->count; i++) {
        hash_add(&idx->table, list->items[i].src_ip, i);
    }
}
