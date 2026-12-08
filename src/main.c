/*
 * main.c  -  starting point of NETGUARD.
 *
 * It only creates the two lists (packets and alerts),
 * gives them to the menu, and cleans up at the end.
 */
#include <stdio.h>
#include "../include/netguard.h"

int main(void)
{
    PacketList packets;
    AlertList  alerts;

    packet_list_init(&packets);
    alert_list_init(&alerts);

    run_menu(&packets, &alerts);   /* the Face takes over until the user quits */

    packet_list_free(&packets);    /* give the memory back */
    alert_list_free(&alerts);
    return 0;
}
