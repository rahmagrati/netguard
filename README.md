# NETGUARD

A simple network intrusion detection system, written in C.
SUP'COM project, "Atelier de programmation C".

## What does it do?

NETGUARD looks at network traffic and warns you when something looks like an attack.
It works in 5 steps:

**watch → note → count → alert → show**

1. **Watch**: read the packets (first from a text file, later live from the network).
2. **Note**: save each packet in memory.
3. **Count**: count things, like how many ports one computer has tried.
4. **Alert**: if a count goes over a limit, raise an alert.
5. **Show**: show a menu, the statistics and a final report.

## The 4 roles

| Person | Nickname | Job | File |
|--------|----------|-----|------|
| Person 1 | **Eyes** | Read packets. First from a simple text file (`data/test1.txt`), live capture with libpcap later. | `src/capture.c` |
| Person 2 | **Brain** | Detection rules: port scan, SYN flood and UDP flood. | `src/detection.c` |
| Person 3 | **Memory** | Store the packets and alerts, and search in them. | `src/storage.c` |
| Person 4 | **Face** | Menu, statistics and final report. | `src/display.c` |

`src/main.c` is the starting point, and `include/netguard.h` holds the `Packet` struct that everyone shares.

## The attacks we look for

- **Port scan**: one computer tries many different ports on another computer.
- **SYN flood**: one computer sends lots of TCP packets with the SYN flag, very fast.
- **UDP flood**: one computer sends lots of UDP packets, very fast.

## The packet file

Each line of `data/test1.txt` is one packet:

```
src_ip dst_ip src_port dst_port protocol size syn
192.168.1.10 10.0.0.5 51000 80 TCP 60 1
```

Lines starting with `#` are comments.

## How to compile and run

Open a terminal in the `netguard` folder, then:

```
gcc -Wall -Iinclude src/*.c -o netguard
./netguard
```

You should see: `NETGUARD is ready.`

## Working together

New to Git? Read [GUIDE.md](GUIDE.md): pull → code → commit → push.

## Folders

```
netguard/
├── include/   header files (.h)
├── src/       code files (.c)
└── data/      test packet files
```
