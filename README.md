# NETGUARD

A simple network intrusion detection system, written in C.
SUP'COM project, "Atelier de programmation C".

## Download (Windows)

**[⬇ Download NETGUARD for Windows](https://github.com/rahmagrati/netguard/releases/latest/download/NETGUARD-v1.0-windows.zip)**

1. Unzip the file.
2. Double-click `NETGUARD.exe`. If Windows says "Windows protected your PC", click **More info → Run anyway** (the app is new and not signed, that's normal for a student project).
3. Click **Open Wireshark file...** and pick `examples/sample.pcap` to see 6 attacks detected.

Live capture also needs [Wireshark](https://www.wireshark.org) (or [Npcap](https://npcap.com)) installed.

## What does it do?

NETGUARD is like a security guard at the door of your computer.
It looks at the network traffic and warns you when something looks like an attack.

**watch → note → count → alert → show**

1. **Watch**: get the packets, from 4 possible places:
   a text file, a Wireshark file, your real network (live), or fake traffic (simulation).
2. **Note**: keep every packet in memory.
3. **Count**: for each computer, count what it did during the last 5 seconds.
4. **Alert**: if a count is too high, raise an alert (LOW, MEDIUM or HIGH).
5. **Show**: a menu to see the packets, the alerts, search, statistics, and save a report.

## The window app (easiest way)

NETGUARD also exists as a real Windows application, with buttons and tables.

**Open it in 2 steps:**

1. In the `netguard` folder, **double-click `build_app.bat`**.
   It builds `NETGUARD.exe` (takes about 10 seconds) and opens it.
2. Next time, just **double-click `NETGUARD.exe`**.
   (Tip: right-click `NETGUARD.exe` → *Show more options* → *Send to* → *Desktop (create shortcut)*.)

**What you see:**

| Part of the window | What it does |
|--------------------|--------------|
| **Open text file...** | Load a `.txt` packet file (try `data/test1.txt`) |
| **Open Wireshark file...** | Load a `.pcap` / `.pcapng` file (try `data/sample.pcap`). You can also **drag a file** onto the window |
| **Simulation** | Make 60 seconds of fake traffic, with or without attacks |
| **Save report...** | Save everything in a text file, and open it |
| **Save as .pcap...** | Save the packets so Wireshark can open them |
| **Network card + Start live capture** | Watch your real network for some seconds. Your Wi-Fi card is chosen for you |
| Tab **Alerts** | The attacks found. Red = HIGH, orange = MEDIUM |
| Tab **Packets** | Every packet, in a table |
| Tab **Statistics** | Protocols in %, top 5 IPs, top 5 ports |
| Tab **Search** | Search by IP (sequential, binary or hash table), by port, or by protocol, and **Compare speed** |
| Tab **Settings** | Change the limits and the time window, then **Apply** |

The window app uses exactly the same C code as the terminal version (the files in `src/`).
Only the "Face" is different: it is in `gui/netguard_gui.c` and uses the Windows API (`windows.h`),
which comes with gcc, so there is nothing to install.

If live capture says it can't open the card: close NETGUARD, right-click `NETGUARD.exe` → **Run as administrator**.

## The terminal version: how to run it (step by step)

You need **gcc** (on Windows: MSYS2 or MinGW).

1. Open PowerShell in the `netguard` folder.
2. Compile (turn the C code into a program):

   ```
   gcc src/*.c -o netguard
   ```

3. Run it:

   ```
   ./netguard
   ```

4. Type `1`, then press **Enter** (this loads the sample file `data/test1.txt`).
   You should see: `662 packets loaded, 6 alert(s) found.`
5. Type `6` to see the alerts:

   ```
   [MEDIUM] at   12.00s  PORT SCAN      192.168.1.66 -> 10.0.0.5        : 30 different ports
   [MEDIUM] at   14.00s  BAD FLAGS      192.168.1.66 -> 10.0.0.5        : 1 strange packets
   [MEDIUM] at   21.00s  SYN FLOOD       172.16.0.99 -> 10.0.0.5        : 150 packets
   [MEDIUM] at   31.60s  UDP FLOOD       10.10.10.50 -> 10.0.0.8        : 250 packets
   [MEDIUM] at   41.00s  ICMP FLOOD      10.10.10.77 -> 10.0.0.5        : 80 packets
   [HIGH  ] at   50.00s  LAND ATTACK        10.0.0.5 -> 10.0.0.5        : 1 packets to itself
   ```

## The menu

| Choice | What it does |
|--------|--------------|
| 1 | Load a **text file** written by hand (format below) |
| 2 | Load a **Wireshark file** (`.pcap` or `.pcapng`). Try `data/sample.pcap` |
| 3 | **Live capture**: watch your real network for N seconds, alerts appear at once |
| 4 | **Simulation**: make fake traffic (with or without attacks) to test the detection |
| 5 | Show the packets |
| 6 | Show the alerts |
| 7 | Search: by IP (3 methods + speed comparison), by port, by protocol, alerts by severity |
| 8 | Statistics: protocols in %, top 5 IPs, top 5 ports, alerts by severity |
| 9 | Settings: change the limits and the time window |
| 10 | Save a full report in `report.txt` |
| 11 | Save the packets as a `.pcap` file that you can open in Wireshark |
| 0 | Quit |

## The 4 ways to get packets

### 1. Text file (easiest)
Each line is one packet:

```
time   src_ip       dst_ip   src_port dst_port protocol size flags
0.250  192.168.1.10 10.0.0.5 51000    80       TCP      60   SYN
```

- `time` = seconds since the start.
- `flags` = TCP flags joined with `+` (for example `SYN`, `ACK`, `SYN+ACK`, `FIN+PSH+URG`), or `-` if none.
- Lines starting with `#` are comments. Open `data/test1.txt` to see an example with 6 attacks.

### 2. Wireshark file
1. In Wireshark, start a capture, then stop it.
2. **File → Save As**, pick a name, for example `my_capture.pcapng`.
3. In NETGUARD, choose `2` and type the full path of the file.

NETGUARD reads both `.pcap` and `.pcapng`. Only IPv4 packets (TCP, UDP, ICMP) are used. Others (IPv6, ARP...) are skipped.

### 3. Live capture
NETGUARD watches your network card directly, like Wireshark.

- **What you need:** Npcap. It is installed automatically with **Wireshark**, so if Wireshark works on your laptop, you are ready. (Without Wireshark: get Npcap at https://npcap.com. On Linux: `sudo apt install libpcap0.8`.)
- Choose `3`, then pick your card in the list. **Wi-Fi** (for example "Realtek ... WiFi") or **Ethernet** is usually the right one.
- Open a website while it watches, to make traffic.
- If the list is empty or the card doesn't open, run PowerShell **as administrator**.

**To test an attack for real**: on the same Wi-Fi, a teammate runs a port scan (for example with the free tool `nmap`: `nmap <your IP>`) against your laptop while NETGUARD watches. You should get a PORT SCAN alert. ⚠️ Only do this between your own laptops, never on someone else's computer or network.

### 4. Simulation
Choose `4` to make fake traffic: normal browsing from 5 computers, plus (if you say `y`) a port scan, a SYN flood, a UDP flood, a ping flood and some strange packets. Useful to test without a network.

## The attacks we look for

Every computer gets counters that go back to zero every **time window** (5 seconds).
All limits can be changed with menu `9`.

| Attack | What it means in plain words | Rule (in 5 seconds) |
|--------|------------------------------|---------------------|
| **PORT SCAN** | Knocking on many doors (ports) to find an open one. | more than **20** different ports |
| **SYN FLOOD** | Sending tons of "hello, let's connect" (SYN) to tire a server. | more than **100** SYN |
| **UDP FLOOD** | Sending tons of UDP packets to tire a server. | more than **200** UDP |
| **ICMP FLOOD** | Sending tons of "ping" packets. | more than **50** pings |
| **BAD FLAGS** | TCP packets with flags that never happen normally (SYN+FIN, no flag, FIN+PSH+URG). Hackers use them to probe. | at least 1 |
| **LAND ATTACK** | A fake packet "from" a computer "to" itself. Can crash old systems. | at least 1 |

**Severity:** MEDIUM when the limit is passed, HIGH when the count is more than twice the limit. LAND ATTACK is always HIGH.

## The 3 search methods (menu 7)

We look for all packets sent by one IP:

| Method | How it works | Steps for 1 000 000 packets |
|--------|--------------|----------------------------|
| **Sequential** | Look at every packet, one by one. | 1 000 000 |
| **Binary** | Sort the packets by IP once. Then open in the middle, like a dictionary, and keep the right half. | about 20 |
| **Hash table** | A formula turns the IP into a box number. Go straight to that box. | about 1 |

Choice `4` in the search menu measures the real time of each method.

## The 4 roles (who owns which files)

| Person | Nickname | Job | Files |
|--------|----------|-----|-------|
| Person 1 | **Eyes** | Get packets: text files, Wireshark files, live capture. Read the raw bytes (Ethernet → IP → TCP/UDP/ICMP). | `src/capture.c`, `src/live.c` |
| Person 2 | **Brain** | Detection rules with time windows, anomalies, and the simulation. | `src/detection.c`, `src/simulation.c` |
| Person 3 | **Memory** | Growing array of packets, linked list of alerts, hash table, the 3 searches. | `src/storage.c`, `src/search.c` |
| Person 4 | **Face** | Menu, display, settings, statistics, report, and the window app. | `src/display.c`, `src/stats.c`, `gui/netguard_gui.c` |

- `src/main.c` is the starting point.
- `include/netguard.h` is the "map": all the structures and the list of every function.

**Tip for learning:** read in this order:
`netguard.h` → `main.c` → `storage.c` → `capture.c` → `detection.c` → `search.c` → `stats.c` → `display.c` → `simulation.c` → `live.c`.
Every file starts with an explanation, and every step has a comment.

## Run the tests

The tests check that everything works (28 checks: reading files, detection, Wireshark files, search, no false alarms on normal traffic).

```
gcc -DNETGUARD_TEST src/*.c tests/test_netguard.c -o run_tests
./run_tests
```

You should see `28 passed, 0 failed`. Run them after every change.
(If you have `make`: `make` builds the terminal program, `make app` the window app, `make test` runs the tests.)

## Working together

New to Git? Read [GUIDE.md](GUIDE.md): pull → code → commit → push.

## Folders

```
netguard/
├── include/netguard.h   shared structures and functions
├── src/                 the code (2 files per person + main.c)
├── gui/                 the window app (netguard_gui.c + icon and settings for Windows)
├── build_app.bat        double-click to build and open NETGUARD.exe
├── tests/               automatic tests
├── data/test1.txt       sample traffic as text (6 attacks)
├── data/sample.pcap     the same traffic as a Wireshark file
├── Makefile             optional, for "make"
└── GUIDE.md             how to use Git as a team
```

## Ideas to go further

- IPv6 support (Person 1).
- Remember which IPs already attacked and block-list them (Person 2).
- Search by time range (Person 3).
- Colors in the terminal, or export the alerts to CSV for Excel (Person 4).
