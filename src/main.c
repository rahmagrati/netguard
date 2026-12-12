/*
 * main.c  -  starting point of NETGUARD.
 *
 * It prepares the "App" box (packets, alerts, settings, search index),
 * gives it to the menu, and cleans everything up when the user quits.
 */
#include <stdlib.h>
#include <time.h>
#include "../include/netguard.h"

/* The tests and the window app (gui/) have their own main(), so we hide this one. */
#if !defined(NETGUARD_TEST) && !defined(NETGUARD_GUI)
int main(void)
{
    /* 'static' because App contains the hash table, which is a bit big. */
    static App app;

    srand((unsigned) time(NULL));     /* random numbers for the simulation */

    packet_list_init(&app.packets);
    alert_list_init(&app.alerts);
    config_default(&app.config);
    index_init(&app.index);

    run_menu(&app);                   /* the Face takes over until the user quits */

    /* give all the memory back */
    detect_reset(&app.alerts);
    packet_list_free(&app.packets);
    index_free(&app.index);
    return 0;
}
#endif
