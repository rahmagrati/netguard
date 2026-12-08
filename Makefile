# Makefile - optional. If you have "make", type:
#   make        -> build netguard
#   make test   -> build and run the tests
#   make clean  -> delete the built files
# Without make, use the gcc commands written in README.md.

CC     = gcc
CFLAGS = -Wall -Wextra

netguard: src/*.c include/netguard.h
	$(CC) $(CFLAGS) src/*.c -o netguard

test: src/*.c tests/test_netguard.c include/netguard.h
	$(CC) $(CFLAGS) -DNETGUARD_TEST src/*.c tests/test_netguard.c -o run_tests
	./run_tests

clean:
	rm -f netguard netguard.exe run_tests run_tests.exe report.txt my_traffic.pcap
