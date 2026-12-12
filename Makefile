# Makefile - optional. If you have "make", type:
#   make        -> build netguard (terminal version)
#   make app    -> build NETGUARD.exe (window version, Windows only)
#   make test   -> build and run the tests
#   make clean  -> delete the built files
# Without make, use the gcc commands written in README.md.

CC     = gcc
CFLAGS = -Wall -Wextra

netguard: src/*.c include/netguard.h
	$(CC) $(CFLAGS) src/*.c -o netguard

app: src/*.c gui/netguard_gui.c include/netguard.h
	windres gui/netguard.rc -O coff -o gui/netguard_res.o
	$(CC) $(CFLAGS) -DNETGUARD_GUI src/*.c gui/netguard_gui.c gui/netguard_res.o -o NETGUARD.exe -mwindows -lcomctl32 -lcomdlg32 -lshell32 -static

test: src/*.c tests/test_netguard.c include/netguard.h
	$(CC) $(CFLAGS) -DNETGUARD_TEST src/*.c tests/test_netguard.c -o run_tests
	./run_tests

clean:
	rm -f netguard netguard.exe NETGUARD.exe gui/netguard_res.o run_tests run_tests.exe report.txt my_traffic.pcap
