# NETGUARD

A simple network intrusion detection system, written in C.
SUP'COM project, "Atelier de programmation C".

## What does it do?

NETGUARD looks at network traffic and warns you when something looks like an attack.
It works in 5 steps:

**watch → note → count → alert → show**

1. **Watch**: read the packets from a text file (later: live from the network).
2. **Note**: save each packet in memory.
3. **Count**: for each computer, count how many ports it tried, how many SYN and UDP packets it sent.
4. **Alert**: if a count goes over a limit, raise an alert.
5. **Show**: a menu to see the packets, the alerts, the statistics, and save a report.

## How to run it (step by step)

You need **gcc** installed (on Windows: MSYS2 or MinGW).

1. Open a terminal (PowerShell) in the `netguard` folder.
2. Compile (turn the C code into a program):

   ```
   gcc src/*.c -o netguard
   ```

3. Run it:

   ```
   ./netguard
   ```

4. In the menu, type `1` then press **Enter** twice. This loads the sample file `data/test1.txt`.
   You should see: `340 packets loaded, 3 alert(s) found.`
5. Type `3` to see the alerts:

   ```
   [ALERT] PORT SCAN from 192.168.1.66    : tried 30 different ports
   [ALERT] SYN FLOOD from 172.16.0.99     : sent 120 packets
   [ALERT] UDP FLOOD from 10.10.10.50     : sent 150 packets
   ```

6. Try the other options: `2` shows all packets, `4` searches an IP (try `192.168.1.12`),
   `5` shows statistics, `6` saves everything in `report.txt`, `0` quits.

## The 4 roles (who wrote what)

| Person | Nickname | Job | File |
|--------|----------|-----|------|
| Person 1 | **Eyes** | Read packets from the text file. Live capture with libpcap later. | `src/capture.c` |
| Person 2 | **Brain** | Detection rules: port scan, SYN flood and UDP flood. | `src/detection.c` |
| Person 3 | **Memory** | Store packets and alerts in growing arrays, search by IP. | `src/storage.c` |
| Person 4 | **Face** | Menu, show packets and alerts, statistics, report file. | `src/display.c` |

- `src/main.c` is the starting point: it creates the lists and starts the menu.
- `include/netguard.h` holds what everyone shares: the `Packet` and `Alert` structs,
  the limits, and the list of all functions.

**Tip for learning:** read the files in this order:
`netguard.h` → `main.c` → `capture.c` → `storage.c` → `detection.c` → `display.c`.
Every file has comments that explain each step.

## The attacks we look for

The limits are in `include/netguard.h`. Change them to make NETGUARD more or less strict.

| Attack | What it means | Rule |
|--------|---------------|------|
| **Port scan** | One computer knocks on many doors (ports) to find an open one. | more than **20** different ports from one IP |
| **SYN flood** | One computer sends tons of "hello, let's connect" (SYN) packets to overload a server. | more than **100** SYN packets from one IP |
| **UDP flood** | One computer sends tons of UDP packets to overload a server. | more than **100** UDP packets from one IP |

## The packet file

Each line of `data/test1.txt` is one packet:

```
src_ip       dst_ip   src_port dst_port protocol size syn
192.168.1.10 10.0.0.5 51000    80       TCP      60   1
```

- `syn` is `1` if the packet is a TCP SYN ("let's connect"), otherwise `0`.
- Lines starting with `#` are comments.

You can write your own files with the same format and load them with option `1`.

## Working together

New to Git? Read [GUIDE.md](GUIDE.md): pull → code → commit → push.

## Folders

```
netguard/
├── include/   netguard.h (shared structs and functions)
├── src/       main.c, capture.c, detection.c, storage.c, display.c
└── data/      test1.txt (sample traffic with 3 attacks)
```

## Next steps (ideas)

- Live capture from the network with libpcap (Person 1).
- Detect attacks only inside a time window, for example "100 SYN in 10 seconds" (Person 2).
- Sort the packets, or search by port (Person 3).
- Show the top 5 busiest computers (Person 4).
