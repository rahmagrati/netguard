/*
 * netguard_gui.c  -  NETGUARD as a Windows application (windows and buttons).
 *
 * This file is ONLY the "Face" in a window. All the real work is done by the
 * same C files as the terminal version (src/): the Eyes load the packets,
 * the Brain finds attacks, the Memory stores and searches.
 *
 * It uses the Win32 API: the functions Windows itself offers in C
 * (windows.h). No extra library to install.
 *
 * How a Windows program works, in 4 ideas:
 *   1. We create a main window, then "controls" inside it (buttons, tables...).
 *   2. Windows sends MESSAGES to our window: "a button was clicked",
 *      "the user changed tab", "the window is closing"...
 *   3. One function, window_proc, receives every message and reacts.
 *   4. main() just waits for messages forever (the "message loop").
 *
 * Build: double-click build_app.bat (it shows the 2 commands it uses).
 */
#include <windows.h>
#include <commctrl.h>
#include <commdlg.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "../include/netguard.h"

/* ---------------- Numbers that name each control ---------------- */
enum {
    ID_OPEN_TXT = 101, ID_OPEN_PCAP, ID_SIMULATE, ID_SAVE_REPORT, ID_SAVE_PCAP,
    ID_CARD, ID_SECONDS, ID_LIVE, ID_TAB,
    ID_ALERTS, ID_PACKETS, ID_STATS,
    ID_SEARCH_FIELD, ID_SEARCH_VALUE, ID_SEARCH_METHOD, ID_SEARCH_GO, ID_SEARCH_COMPARE,
    ID_SEARCH_INFO, ID_SEARCH_LIST,
    ID_SET_WINDOW, ID_SET_PORTS, ID_SET_SYN, ID_SET_UDP, ID_SET_ICMP,
    ID_SET_APPLY, ID_SET_DEFAULT, ID_STATUS
};
#define WM_CAPTURE_DONE (WM_APP + 1)   /* our own message: "live capture finished" */
#define TIMER_CAPTURE   1

/* ---------------- Everything the window needs to remember ---------------- */
static App   app;                     /* packets, alerts, settings, search index */
static HWND  main_window, tab, status_bar;
static HWND  alerts_list, packets_list, stats_box;
static HWND  search_field, search_value, search_method, search_info, search_list;
static HWND  card_box, seconds_box, live_button;
static HWND  setting_box[5];
static HWND  pages[5][20];            /* the controls of each tab */
static int   page_size[5];
static HFONT font, mono_font;
static HBRUSH background;               /* light gray, the same as inside the tabs */
static int   dpi = 96;                /* screen sharpness, to scale sizes */

static int  *search_results = NULL;   /* positions of the packets found */
static int   search_count = 0;

static int    capturing = 0;          /* 1 while live capture runs */
static int    capture_card, capture_seconds;
static time_t capture_start;

enum { PAGE_ALERTS, PAGE_PACKETS, PAGE_STATS, PAGE_SEARCH, PAGE_SETTINGS };

/* Scales a size for the screen (so the app looks right at 125%, 150%...). */
static int S(int x) { return MulDiv(x, dpi, 96); }

/* ======================================================================= */
/*  Small helpers to create controls                                       */
/* ======================================================================= */

static HWND make(const char *type, const char *text, DWORD style,
                 int x, int y, int w, int h, int id, int page)
{
    DWORD ex = (strcmp(type, "EDIT") == 0 || strcmp(type, WC_LISTVIEWA) == 0) ? WS_EX_CLIENTEDGE : 0;
    HWND h_ctrl = CreateWindowExA(ex, type, text, WS_CHILD | WS_VISIBLE | style,
                                  S(x), S(y), S(w), S(h), main_window,
                                  (HMENU) (INT_PTR) id, GetModuleHandle(NULL), NULL);
    SendMessage(h_ctrl, WM_SETFONT, (WPARAM) font, TRUE);
    if (page >= 0) {                                 /* belongs to one tab */
        pages[page][page_size[page]++] = h_ctrl;
    }
    return h_ctrl;
}

static HWND make_button(const char *text, int x, int y, int w, int id, int page)
{
    return make("BUTTON", text, BS_PUSHBUTTON | WS_TABSTOP, x, y, w, 30, id, page);
}

static HWND make_label(const char *text, int x, int y, int w, int page)
{
    return make("STATIC", text, 0, x, y + 4, w, 22, 0, page);
}

static HWND make_edit(const char *text, int x, int y, int w, int id, int page)
{
    return make("EDIT", text, ES_AUTOHSCROLL | WS_TABSTOP, x, y, w, 26, id, page);
}

static HWND make_combo(int x, int y, int w, int id, int page)
{
    return make("COMBOBOX", "", CBS_DROPDOWNLIST | WS_VSCROLL | WS_TABSTOP, x, y, w, 300, id, page);
}

static HWND make_table(int x, int y, int w, int h, int id, int page, int owner_data)
{
    DWORD style = LVS_REPORT | LVS_SHOWSELALWAYS | (owner_data ? LVS_OWNERDATA : 0);
    HWND lv = make(WC_LISTVIEWA, "", style, x, y, w, h, id, page);
    ListView_SetExtendedListViewStyle(lv, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER);
    return lv;
}

static void add_column(HWND lv, int index, const char *title, int width)
{
    LVCOLUMNA col;
    memset(&col, 0, sizeof(col));
    col.mask = LVCF_TEXT | LVCF_WIDTH;
    col.pszText = (char *) title;
    col.cx = S(width);
    SendMessageA(lv, LVM_INSERTCOLUMNA, index, (LPARAM) &col);
}

static void set_status(const char *text)
{
    SendMessageA(status_bar, SB_SETTEXTA, 0, (LPARAM) text);
}

/* Makes a text box show a text (Windows needs "\r\n" for a new line). */
static void set_box_text(HWND box, const char *text)
{
    size_t len = strlen(text);
    char *fixed = malloc(len * 2 + 1);
    if (fixed == NULL) return;
    char *out = fixed;
    for (const char *c = text; *c; c++) {
        if (*c == '\n') *out++ = '\r';
        *out++ = *c;
    }
    *out = '\0';
    SetWindowTextA(box, fixed);
    free(fixed);
}

/* ======================================================================= */
/*  Showing the data                                                       */
/* ======================================================================= */

/* Writes one cell of a packet table: column 0 = time, 1 = from... */
static void packet_cell(const Packet *p, int column, char *out, int size)
{
    switch (column) {
    case 0: snprintf(out, size, "%.3f", p->time); break;
    case 1: snprintf(out, size, "%s", p->src_ip); break;
    case 2: snprintf(out, size, "%d", p->src_port); break;
    case 3: snprintf(out, size, "%s", p->dst_ip); break;
    case 4: snprintf(out, size, "%d", p->dst_port); break;
    case 5: snprintf(out, size, "%s", p->protocol); break;
    case 6: snprintf(out, size, "%d", p->size); break;
    case 7:
        if (strcmp(p->protocol, "TCP") == 0) flags_to_text(p->flags, out);
        else out[0] = '\0';
        break;
    default: out[0] = '\0';
    }
}

static void add_packet_columns(HWND lv)
{
    add_column(lv, 0, "Time (s)", 80);
    add_column(lv, 1, "From IP", 130);
    add_column(lv, 2, "Port", 60);
    add_column(lv, 3, "To IP", 130);
    add_column(lv, 4, "Port", 60);
    add_column(lv, 5, "Protocol", 70);
    add_column(lv, 6, "Size", 60);
    add_column(lv, 7, "Flags", 120);
}

static void fill_alerts(void)
{
    ListView_DeleteAllItems(alerts_list);
    int row = 0;
    char text[64];
    for (const Alert *a = app.alerts.head; a != NULL; a = a->next, row++) {
        LVITEMA item;
        memset(&item, 0, sizeof(item));
        item.mask = LVIF_TEXT | LVIF_PARAM;
        item.iItem = row;
        item.pszText = (char *) severity_name(a->severity);
        item.lParam = a->severity;                     /* used to choose the color */
        SendMessageA(alerts_list, LVM_INSERTITEMA, 0, (LPARAM) &item);

        snprintf(text, sizeof(text), "%.2f", a->time);
        ListView_SetItemText(alerts_list, row, 1, text);
        ListView_SetItemText(alerts_list, row, 2, (char *) a->type);
        ListView_SetItemText(alerts_list, row, 3, (char *) a->src_ip);
        ListView_SetItemText(alerts_list, row, 4, (char *) a->dst_ip);
        if      (strcmp(a->type, "PORT SCAN") == 0) snprintf(text, sizeof(text), "%d different ports", a->count);
        else if (strcmp(a->type, "BAD FLAGS") == 0) snprintf(text, sizeof(text), "%d strange packets", a->count);
        else if (strcmp(a->type, "LAND ATTACK") == 0) snprintf(text, sizeof(text), "%d packet(s) to itself", a->count);
        else                                         snprintf(text, sizeof(text), "%d packets", a->count);
        ListView_SetItemText(alerts_list, row, 5, text);
    }
}

static void fill_stats(void)
{
    /* print_stats writes into a FILE*, so we let it write into a temporary
       file, then read that file back into the text box. */
    char path[MAX_PATH];
    GetTempPathA(MAX_PATH, path);
    strcat(path, "netguard_stats.txt");
    FILE *f = fopen(path, "w");
    if (f == NULL) return;
    print_stats(f, &app);
    fclose(f);

    static char buffer[65536];
    f = fopen(path, "r");
    if (f == NULL) return;
    size_t n = fread(buffer, 1, sizeof(buffer) - 1, f);
    buffer[n] = '\0';
    fclose(f);
    remove(path);
    set_box_text(stats_box, buffer);
}

static void update_tab_titles(void)
{
    char title[64];
    TCITEMA item;
    item.mask = TCIF_TEXT;
    item.pszText = title;
    snprintf(title, sizeof(title), "Alerts (%d)", app.alerts.count);
    SendMessageA(tab, TCM_SETITEMA, PAGE_ALERTS, (LPARAM) &item);
    snprintf(title, sizeof(title), "Packets (%d)", app.packets.count);
    SendMessageA(tab, TCM_SETITEMA, PAGE_PACKETS, (LPARAM) &item);
}

/* After every change: refresh every tab and the status bar. */
static void refresh_all(const char *source)
{
    fill_alerts();
    ListView_SetItemCountEx(packets_list, app.packets.count, 0);
    InvalidateRect(packets_list, NULL, TRUE);
    fill_stats();
    search_count = 0;
    ListView_SetItemCountEx(search_list, 0, 0);
    SetWindowTextA(search_info, "Type a value, choose a method, then click Search.");
    update_tab_titles();

    char text[512];
    int high = 0;
    for (const Alert *a = app.alerts.head; a != NULL; a = a->next) high += (a->severity == SEV_HIGH);
    snprintf(text, sizeof(text), "  %s:  %d packets,  %d alert(s)  (%d HIGH)",
             source, app.packets.count, app.alerts.count, high);
    set_status(text);
}

/* After any load: the Brain checks the packets, the Memory builds its index. */
static void after_load(int loaded, const char *source)
{
    if (loaded < 0) {
        char msg[512];
        snprintf(msg, sizeof(msg), "Could not read this file:\n%s", source);
        MessageBoxA(main_window, msg, "NETGUARD", MB_ICONERROR);
        packet_list_clear(&app.packets);
    } else if (loaded == 0) {
        MessageBoxA(main_window, "No IPv4 TCP/UDP/ICMP packets found in this file.",
                    "NETGUARD", MB_ICONWARNING);
    }
    detect_all(&app.packets, &app.config, &app.alerts);
    index_build(&app.index, &app.packets);

    /* show only the file name, not the whole path */
    const char *name = strrchr(source, '\\');
    refresh_all(name ? name + 1 : source);

    TabCtrl_SetCurSel(tab, PAGE_ALERTS);
    for (int p = 0; p < 5; p++)
        for (int i = 0; i < page_size[p]; i++)
            ShowWindow(pages[p][i], p == PAGE_ALERTS ? SW_SHOW : SW_HIDE);
}

/* ======================================================================= */
/*  Button actions                                                         */
/* ======================================================================= */

/* Shows the Windows "Open file" window. Returns 1 if the user picked a file. */
static int ask_file(char *path, const char *filter, int save, const char *default_name)
{
    OPENFILENAMEA ofn;
    memset(&ofn, 0, sizeof(ofn));
    strcpy(path, default_name ? default_name : "");
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = main_window;
    ofn.lpstrFilter = filter;
    ofn.lpstrFile = path;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_NOCHANGEDIR | (save ? OFN_OVERWRITEPROMPT : OFN_FILEMUSTEXIST);
    return save ? GetSaveFileNameA(&ofn) : GetOpenFileNameA(&ofn);
}

/* Opens a file: a .txt file as text, anything else as a Wireshark file. */
static void open_any_file(const char *path)
{
    const char *dot = strrchr(path, '.');
    packet_list_clear(&app.packets);
    if (dot && _stricmp(dot, ".txt") == 0) after_load(load_text_file(path, &app.packets), path);
    else                                    after_load(load_pcap_file(path, &app.packets), path);
}

static void on_open_text(void)
{
    char path[MAX_PATH];
    if (!ask_file(path, "Text files (*.txt)\0*.txt\0All files\0*.*\0", 0, NULL)) return;
    packet_list_clear(&app.packets);
    after_load(load_text_file(path, &app.packets), path);
}

static void on_open_pcap(void)
{
    char path[MAX_PATH];
    if (!ask_file(path, "Wireshark files (*.pcap, *.pcapng)\0*.pcap;*.pcapng;*.cap\0All files\0*.*\0",
                  0, NULL)) return;
    packet_list_clear(&app.packets);
    after_load(load_pcap_file(path, &app.packets), path);
}

static void on_simulate(void)
{
    int answer = MessageBoxA(main_window,
        "Make 60 seconds of fake network traffic.\n\nAdd attacks to it?\n"
        "(Yes = with attacks,  No = normal traffic only)",
        "Simulation", MB_YESNOCANCEL | MB_ICONQUESTION);
    if (answer == IDCANCEL) return;
    packet_list_clear(&app.packets);
    after_load(simulate_traffic(&app.packets, 60, answer == IDYES), "Simulation");
}

static void on_save_report(void)
{
    char path[MAX_PATH];
    if (!ask_file(path, "Text files (*.txt)\0*.txt\0", 1, "report.txt")) return;
    if (!save_report(path, &app)) {
        MessageBoxA(main_window, "Could not save the report.", "NETGUARD", MB_ICONERROR);
        return;
    }
    if (MessageBoxA(main_window, "Report saved. Open it now?", "NETGUARD",
                    MB_YESNO | MB_ICONINFORMATION) == IDYES) {
        ShellExecuteA(main_window, "open", path, NULL, NULL, SW_SHOWNORMAL);
    }
}

static void on_save_pcap(void)
{
    char path[MAX_PATH];
    if (app.packets.count == 0) {
        MessageBoxA(main_window, "There are no packets to save.", "NETGUARD", MB_ICONWARNING);
        return;
    }
    if (!ask_file(path, "Wireshark file (*.pcap)\0*.pcap\0", 1, "my_traffic.pcap")) return;
    if (save_pcap_file(path, &app.packets))
        MessageBoxA(main_window, "Saved. You can open this file with Wireshark.", "NETGUARD", MB_ICONINFORMATION);
    else
        MessageBoxA(main_window, "Could not save the file.", "NETGUARD", MB_ICONERROR);
}

/* ---- Live capture: it runs in a second "thread" (a second worker), so the
        window does not freeze while we wait for packets. ---- */

static DWORD WINAPI capture_thread(LPVOID unused)
{
    (void) unused;
    int captured = live_capture(&app, capture_card, capture_seconds);
    PostMessage(main_window, WM_CAPTURE_DONE, (WPARAM) captured, 0);   /* tell the window */
    return 0;
}

static void enable_buttons(BOOL on)
{
    int ids[] = { ID_OPEN_TXT, ID_OPEN_PCAP, ID_SIMULATE, ID_SAVE_REPORT, ID_SAVE_PCAP,
                  ID_CARD, ID_SECONDS, ID_LIVE, ID_SEARCH_GO, ID_SEARCH_COMPARE, ID_SET_APPLY, ID_SET_DEFAULT };
    for (int i = 0; i < (int) (sizeof(ids) / sizeof(ids[0])); i++) {
        EnableWindow(GetDlgItem(main_window, ids[i]), on);
    }
}

static void on_live(void)
{
    int card = (int) SendMessage(card_box, CB_GETCURSEL, 0, 0);
    char text[16];
    GetWindowTextA(seconds_box, text, sizeof(text));
    int seconds = atoi(text);

    if (card < 0) {
        MessageBoxA(main_window,
            "No network card found.\n\nLive capture needs Npcap. It comes with Wireshark:\n"
            "install Wireshark, then open NETGUARD again.", "NETGUARD", MB_ICONWARNING);
        return;
    }
    if (seconds < 1 || seconds > 3600) {
        MessageBoxA(main_window, "Seconds must be between 1 and 3600.", "NETGUARD", MB_ICONWARNING);
        return;
    }

    /* empty everything; the tables must not read the packets while the thread adds them */
    packet_list_clear(&app.packets);
    detect_reset(&app.alerts);
    ListView_DeleteAllItems(alerts_list);
    ListView_SetItemCountEx(packets_list, 0, 0);
    ListView_SetItemCountEx(search_list, 0, 0);

    capture_card = card + 1;                 /* live_capture counts from 1 */
    capture_seconds = seconds;
    capture_start = time(NULL);
    capturing = 1;
    enable_buttons(FALSE);
    SetTimer(main_window, TIMER_CAPTURE, 500, NULL);   /* update the status twice a second */

    HANDLE thread = CreateThread(NULL, 0, capture_thread, NULL, 0, NULL);
    if (thread) CloseHandle(thread);
}

static void on_capture_tick(void)
{
    char text[256];
    int left = capture_seconds - (int) (time(NULL) - capture_start);
    if (left < 0) left = 0;
    snprintf(text, sizeof(text),
             "  Watching the network... %d second(s) left  -  %d packets, %d alert(s) so far. "
             "Open a website to make traffic.", left, app.packets.count, app.alerts.count);
    set_status(text);
}

static void on_capture_done(int captured)
{
    KillTimer(main_window, TIMER_CAPTURE);
    capturing = 0;
    enable_buttons(TRUE);
    if (captured < 0) {
        MessageBoxA(main_window,
            "Could not open this network card.\n\nTry another card (Wi-Fi or Ethernet), "
            "or close NETGUARD and open it with right-click > Run as administrator.",
            "NETGUARD", MB_ICONERROR);
        refresh_all("Live capture failed");
        return;
    }
    index_build(&app.index, &app.packets);
    refresh_all("Live capture");
    TabCtrl_SetCurSel(tab, PAGE_ALERTS);
    for (int p = 0; p < 5; p++)
        for (int i = 0; i < page_size[p]; i++)
            ShowWindow(pages[p][i], p == PAGE_ALERTS ? SW_SHOW : SW_HIDE);
}

/* ---- Search ---- */

static void on_search(void)
{
    char value[64];
    GetWindowTextA(search_value, value, sizeof(value));
    int field  = (int) SendMessage(search_field, CB_GETCURSEL, 0, 0);
    int method = (int) SendMessage(search_method, CB_GETCURSEL, 0, 0);

    free(search_results);
    search_results = malloc((app.packets.count + 1) * sizeof(int));
    if (search_results == NULL) return;

    const char *how = "";
    if (field == 0) {                       /* source IP */
        if      (method == 0) { search_count = search_sequential(&app.packets, value, search_results); how = "sequential search"; }
        else if (method == 1) { search_count = search_binary(&app.packets, &app.index, value, search_results); how = "binary search"; }
        else                  { search_count = search_hash(&app.index, value, search_results); how = "hash table"; }
    } else if (field == 1) {                /* port */
        search_count = search_by_port(&app.packets, atoi(value), search_results);
        how = "sequential search";
    } else {                                /* protocol */
        for (char *c = value; *c; c++) if (*c >= 'a' && *c <= 'z') *c -= 32;
        search_count = search_by_protocol(&app.packets, value, search_results);
        how = "sequential search";
    }

    char info[256];
    snprintf(info, sizeof(info), "%d packet(s) found for \"%s\" (%s).", search_count, value, how);
    SetWindowTextA(search_info, info);
    ListView_SetItemCountEx(search_list, search_count, 0);
    InvalidateRect(search_list, NULL, TRUE);
}

/* Time of ONE search in microseconds (we repeat it for 0.3 s to measure it). */
static double time_one(const char *ip, int method, int *found)
{
    long repeat = 0;
    clock_t start = clock();
    do {
        for (int r = 0; r < 100; r++) {
            if      (method == 0) *found = search_sequential(&app.packets, ip, NULL);
            else if (method == 1) *found = search_binary(&app.packets, &app.index, ip, NULL);
            else                  *found = search_hash(&app.index, ip, NULL);
        }
        repeat += 100;
    } while (clock() - start < CLOCKS_PER_SEC * 3 / 10);
    return (double) (clock() - start) / CLOCKS_PER_SEC * 1e6 / repeat;
}

static void on_compare(void)
{
    char ip[64];
    GetWindowTextA(search_value, ip, sizeof(ip));
    if (app.packets.count == 0) {
        MessageBoxA(main_window, "Load some packets first.", "NETGUARD", MB_ICONWARNING);
        return;
    }
    SetCursor(LoadCursor(NULL, IDC_WAIT));
    int f1, f2, f3;
    double t1 = time_one(ip, 0, &f1), t2 = time_one(ip, 1, &f2), t3 = time_one(ip, 2, &f3);
    char msg[512];
    snprintf(msg, sizeof(msg),
        "Time for ONE search of the packets sent by %s\n(%d packets in memory):\n\n"
        "Sequential search :  %9.3f microseconds   (%d found)\n"
        "Binary search       :  %9.3f microseconds   (%d found)\n"
        "Hash table           :  %9.3f microseconds   (%d found)\n\n"
        "Sequential looks at every packet, binary cuts the list in two\n"
        "again and again, and the hash table goes straight to the right box.",
        ip, app.packets.count, t1, f1, t2, f2, t3, f3);
    MessageBoxA(main_window, msg, "Compare the 3 search methods", MB_ICONINFORMATION);
}

/* ---- Settings ---- */

static void show_settings(void)
{
    char text[32];
    snprintf(text, sizeof(text), "%d", (int) app.config.window);      SetWindowTextA(setting_box[0], text);
    snprintf(text, sizeof(text), "%d", app.config.port_scan_limit);   SetWindowTextA(setting_box[1], text);
    snprintf(text, sizeof(text), "%d", app.config.syn_flood_limit);   SetWindowTextA(setting_box[2], text);
    snprintf(text, sizeof(text), "%d", app.config.udp_flood_limit);   SetWindowTextA(setting_box[3], text);
    snprintf(text, sizeof(text), "%d", app.config.icmp_flood_limit);  SetWindowTextA(setting_box[4], text);
}

static int read_setting(int i, int min, int max)
{
    char text[32];
    GetWindowTextA(setting_box[i], text, sizeof(text));
    int v = atoi(text);
    if (v < min) v = min;
    if (v > max) v = max;
    return v;
}

static void on_apply_settings(void)
{
    app.config.window           = read_setting(0, 1, 3600);
    app.config.port_scan_limit  = read_setting(1, 1, 250);
    app.config.syn_flood_limit  = read_setting(2, 1, 1000000);
    app.config.udp_flood_limit  = read_setting(3, 1, 1000000);
    app.config.icmp_flood_limit = read_setting(4, 1, 1000000);
    show_settings();                          /* show the corrected values */
    detect_all(&app.packets, &app.config, &app.alerts);
    refresh_all("New settings applied");
}

/* ======================================================================= */
/*  Creating the window content                                            */
/* ======================================================================= */

static void create_controls(void)
{
    /* row 1: get packets and save */
    make_button("Open text file...",       10, 10, 140, ID_OPEN_TXT, -1);
    make_button("Open Wireshark file...", 158, 10, 170, ID_OPEN_PCAP, -1);
    make_button("Simulation",             336, 10, 110, ID_SIMULATE, -1);
    make_button("Save report...",         454, 10, 130, ID_SAVE_REPORT, -1);
    make_button("Save as .pcap...",       592, 10, 140, ID_SAVE_PCAP, -1);

    /* row 2: live capture */
    make_label("Network card:", 10, 50, 95, -1);
    card_box = make_combo(105, 50, 430, ID_CARD, -1);
    make_label("Seconds:", 548, 50, 60, -1);
    seconds_box = make_edit("30", 610, 50, 50, ID_SECONDS, -1);
    live_button = make_button("Start live capture", 672, 48, 160, ID_LIVE, -1);

    /* the tabs */
    tab = make(WC_TABCONTROLA, "", WS_CLIPSIBLINGS, 10, 90, 980, 520, ID_TAB, -1);
    const char *titles[5] = { "Alerts", "Packets", "Statistics", "Search", "Settings" };
    for (int i = 0; i < 5; i++) {
        TCITEMA item;
        item.mask = TCIF_TEXT;
        item.pszText = (char *) titles[i];
        SendMessageA(tab, TCM_INSERTITEMA, i, (LPARAM) &item);
    }

    /* page area inside the tab */
    int x = 20, y = 128, w = 960, h = 470;

    /* Alerts page */
    alerts_list = make_table(x, y, w, h, ID_ALERTS, PAGE_ALERTS, 0);
    add_column(alerts_list, 0, "Severity", 80);
    add_column(alerts_list, 1, "Time (s)", 80);
    add_column(alerts_list, 2, "Attack", 120);
    add_column(alerts_list, 3, "From (attacker)", 150);
    add_column(alerts_list, 4, "To (victim)", 150);
    add_column(alerts_list, 5, "What we counted", 200);

    /* Packets page */
    packets_list = make_table(x, y, w, h, ID_PACKETS, PAGE_PACKETS, 1);
    add_packet_columns(packets_list);

    /* Statistics page */
    stats_box = make("EDIT", "", ES_MULTILINE | ES_READONLY | WS_VSCROLL, x, y, w, h, ID_STATS, PAGE_STATS);
    SendMessage(stats_box, WM_SETFONT, (WPARAM) mono_font, TRUE);

    /* Search page */
    make_label("Search by:", x, y, 70, PAGE_SEARCH);
    search_field = make_combo(x + 72, y, 120, ID_SEARCH_FIELD, PAGE_SEARCH);
    SendMessageA(search_field, CB_ADDSTRING, 0, (LPARAM) "Source IP");
    SendMessageA(search_field, CB_ADDSTRING, 0, (LPARAM) "Port");
    SendMessageA(search_field, CB_ADDSTRING, 0, (LPARAM) "Protocol");
    SendMessage(search_field, CB_SETCURSEL, 0, 0);
    make_label("Value:", x + 205, y, 45, PAGE_SEARCH);
    search_value = make_edit("172.16.0.99", x + 250, y, 150, ID_SEARCH_VALUE, PAGE_SEARCH);
    make_label("Method:", x + 415, y, 55, PAGE_SEARCH);
    search_method = make_combo(x + 470, y, 150, ID_SEARCH_METHOD, PAGE_SEARCH);
    SendMessageA(search_method, CB_ADDSTRING, 0, (LPARAM) "Sequential");
    SendMessageA(search_method, CB_ADDSTRING, 0, (LPARAM) "Binary");
    SendMessageA(search_method, CB_ADDSTRING, 0, (LPARAM) "Hash table");
    SendMessage(search_method, CB_SETCURSEL, 2, 0);
    make_button("Search", x + 635, y - 2, 90, ID_SEARCH_GO, PAGE_SEARCH);
    make_button("Compare speed", x + 735, y - 2, 130, ID_SEARCH_COMPARE, PAGE_SEARCH);
    search_info = make_label("", x, y + 34, w, PAGE_SEARCH);
    search_list = make_table(x, y + 64, w, h - 64, ID_SEARCH_LIST, PAGE_SEARCH, 1);
    add_packet_columns(search_list);

    /* Settings page */
    const char *names[5] = {
        "Time window (seconds):",
        "PORT SCAN: alert above how many different ports:",
        "SYN FLOOD: alert above how many SYN packets:",
        "UDP FLOOD: alert above how many UDP packets:",
        "ICMP FLOOD: alert above how many pings:"
    };
    for (int i = 0; i < 5; i++) {
        make_label(names[i], x + 10, y + 10 + i * 40, 330, PAGE_SETTINGS);
        setting_box[i] = make_edit("", x + 345, y + 10 + i * 40, 80, ID_SET_WINDOW + i, PAGE_SETTINGS);
    }
    make_button("Apply", x + 10, y + 220, 100, ID_SET_APPLY, PAGE_SETTINGS);
    make_button("Default values", x + 120, y + 220, 140, ID_SET_DEFAULT, PAGE_SETTINGS);
    make("STATIC",
         "The counters of every computer go back to zero at the end of each time window.\n"
         "Smaller numbers = more alerts (more sensitive). Bigger numbers = fewer alerts.\n"
         "When you click Apply, the packets already loaded are checked again.",
         0, x + 10, y + 270, 900, 70, 0, PAGE_SETTINGS);
    show_settings();

    /* the tab must be BEHIND the controls of the pages */
    SetWindowPos(tab, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);

    /* status bar at the bottom */
    status_bar = CreateWindowExA(0, STATUSCLASSNAMEA, "", WS_CHILD | WS_VISIBLE,
                                 0, 0, 0, 0, main_window, (HMENU) ID_STATUS, GetModuleHandle(NULL), NULL);
    SendMessage(status_bar, WM_SETFONT, (WPARAM) font, TRUE);

    /* show only the first page */
    for (int p = 1; p < 5; p++)
        for (int i = 0; i < page_size[p]; i++) ShowWindow(pages[p][i], SW_HIDE);

    /* fill the list of network cards (needs Npcap) */
    static char cards[32][128];
    int n = live_get_interfaces(cards, 32);
    int best = -1;
    for (int i = 0; i < n; i++) {
        SendMessageA(card_box, CB_ADDSTRING, 0, (LPARAM) cards[i]);
        /* guess the right card: the first one that says Wi-Fi / Wireless */
        if (best < 0 && (strstr(cards[i], "Wi-Fi") || strstr(cards[i], "WiFi") || strstr(cards[i], "Wireless"))
            && !strstr(cards[i], "Direct") && !strstr(cards[i], "Virtual")) best = i;
    }
    if (n > 0) SendMessage(card_box, CB_SETCURSEL, best >= 0 ? best : 0, 0);
    if (n < 0) {
        SendMessageA(card_box, CB_ADDSTRING, 0, (LPARAM) "(Npcap not found: install Wireshark for live capture)");
    }

    set_status("  Welcome! Open a file, start a live capture, or try the Simulation.");
}

/* ======================================================================= */
/*  The window procedure: receives every message                           */
/* ======================================================================= */

static LRESULT CALLBACK window_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_CREATE:
        main_window = hwnd;
        create_controls();
        return 0;

    case WM_COMMAND:                                   /* a button was clicked */
        switch (LOWORD(wp)) {
        case ID_OPEN_TXT:       on_open_text();      break;
        case ID_OPEN_PCAP:      on_open_pcap();      break;
        case ID_SIMULATE:       on_simulate();       break;
        case ID_SAVE_REPORT:    on_save_report();    break;
        case ID_SAVE_PCAP:      on_save_pcap();      break;
        case ID_LIVE:           on_live();           break;
        case ID_SEARCH_GO:      on_search();         break;
        case ID_SEARCH_COMPARE: on_compare();        break;
        case ID_SET_APPLY:      on_apply_settings(); break;
        case ID_SET_DEFAULT:    config_default(&app.config); show_settings(); on_apply_settings(); break;
        }
        return 0;

    case WM_NOTIFY: {
        NMHDR *info = (NMHDR *) lp;

        /* the user clicked on another tab: show its page, hide the others */
        if (info->idFrom == ID_TAB && info->code == TCN_SELCHANGE) {
            int current = TabCtrl_GetCurSel(tab);
            for (int p = 0; p < 5; p++)
                for (int i = 0; i < page_size[p]; i++)
                    ShowWindow(pages[p][i], p == current ? SW_SHOW : SW_HIDE);
            return 0;
        }

        /* a packet table asks for the text of one cell (we give it only when needed,
           so the table stays fast even with 100 000 packets) */
        if (info->code == LVN_GETDISPINFOA && !capturing) {
            NMLVDISPINFOA *d = (NMLVDISPINFOA *) lp;
            if (d->item.mask & LVIF_TEXT) {
                int row = d->item.iItem;
                const Packet *p = NULL;
                if (info->idFrom == ID_PACKETS && row < app.packets.count) p = &app.packets.items[row];
                if (info->idFrom == ID_SEARCH_LIST && row < search_count) p = &app.packets.items[search_results[row]];
                if (p) packet_cell(p, d->item.iSubItem, d->item.pszText, d->item.cchTextMax);
            }
            return 0;
        }

        /* colors in the alerts table: red = HIGH, orange = MEDIUM */
        if (info->idFrom == ID_ALERTS && info->code == NM_CUSTOMDRAW) {
            NMLVCUSTOMDRAW *cd = (NMLVCUSTOMDRAW *) lp;
            if (cd->nmcd.dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
            if (cd->nmcd.dwDrawStage == CDDS_ITEMPREPAINT) {
                if (cd->nmcd.lItemlParam == SEV_HIGH)        cd->clrTextBk = RGB(255, 205, 205);
                else if (cd->nmcd.lItemlParam == SEV_MEDIUM) cd->clrTextBk = RGB(255, 235, 200);
                else                                          cd->clrTextBk = RGB(255, 255, 220);
                return CDRF_NEWFONT;
            }
        }
        break;
    }

    case WM_DROPFILES: {                               /* a file was dragged onto the window */
        char path[MAX_PATH];
        DragQueryFileA((HDROP) wp, 0, path, MAX_PATH);
        DragFinish((HDROP) wp);
        if (!capturing) open_any_file(path);
        return 0;
    }

    case WM_CTLCOLORSTATIC:                            /* paint labels with the right background */
        if ((HWND) lp == stats_box) return (LRESULT) GetStockObject(WHITE_BRUSH);
        SetBkColor((HDC) wp, RGB(249, 249, 249));
        return (LRESULT) background;

    case WM_TIMER:
        if (wp == TIMER_CAPTURE) on_capture_tick();
        return 0;

    case WM_CAPTURE_DONE:
        on_capture_done((int) wp);
        return 0;

    case WM_SIZE:
        SendMessage(status_bar, WM_SIZE, 0, 0);
        return 0;

    case WM_CLOSE:
        if (capturing) {
            MessageBoxA(hwnd, "Please wait until the live capture is finished.", "NETGUARD", MB_ICONINFORMATION);
            return 0;
        }
        DestroyWindow(hwnd);
        return 0;

    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

/* ======================================================================= */
/*  main: create the window, then wait for messages                        */
/* ======================================================================= */

int main(int argc, char *argv[])
{
    srand((unsigned) time(NULL));
    packet_list_init(&app.packets);
    alert_list_init(&app.alerts);
    config_default(&app.config);
    index_init(&app.index);

    /* load the modern look of buttons and tables */
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_TAB_CLASSES | ICC_BAR_CLASSES };
    InitCommonControlsEx(&icc);

    /* screen sharpness and fonts */
    HDC screen = GetDC(NULL);
    dpi = GetDeviceCaps(screen, LOGPIXELSY);
    ReleaseDC(NULL, screen);
    font = CreateFontA(-S(13), 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0,
                       CLEARTYPE_QUALITY, 0, "Segoe UI");
    mono_font = CreateFontA(-S(14), 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0,
                            CLEARTYPE_QUALITY, FIXED_PITCH, "Consolas");

    /* describe our kind of window, then create it */
    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = window_proc;
    wc.hInstance = GetModuleHandle(NULL);
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hIcon = LoadIcon(GetModuleHandle(NULL), MAKEINTRESOURCE(1));
    if (wc.hIcon == NULL) wc.hIcon = LoadIcon(NULL, IDI_SHIELD);
    background = CreateSolidBrush(RGB(249, 249, 249));
    wc.hbrBackground = background;
    wc.lpszClassName = "NetguardWindow";
    RegisterClassA(&wc);

    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    RECT r = { 0, 0, S(1000), S(645) };          /* size of the inside of the window */
    AdjustWindowRect(&r, style, FALSE);
    HWND hwnd = CreateWindowA("NetguardWindow", "NETGUARD - Network Intrusion Detection", style,
                              CW_USEDEFAULT, CW_USEDEFAULT, r.right - r.left, r.bottom - r.top,
                              NULL, NULL, GetModuleHandle(NULL), NULL);
    ShowWindow(hwnd, SW_SHOW);
    DragAcceptFiles(hwnd, TRUE);                 /* allow drag and drop of files */
    if (argc > 1) open_any_file(argv[1]);        /* NETGUARD.exe myfile.pcap */

    /* the message loop: wait for a message, send it to window_proc, again and again */
    MSG msg;
    while (GetMessage(&msg, NULL, 0, 0) > 0) {
        if (!IsDialogMessage(hwnd, &msg)) {      /* lets the Tab key move between fields */
            TranslateMessage(&msg);
            DispatchMessage(&msg);
        }
    }

    detect_reset(&app.alerts);
    packet_list_free(&app.packets);
    index_free(&app.index);
    free(search_results);
    return 0;
}
