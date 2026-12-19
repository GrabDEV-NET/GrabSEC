// SPDX-License-Identifier: MIT
// Copyright (c) GrabDEV.NET
//
// Harmless stand-in for a spreading IoT bot, for GrabSEC's runtime
// simulation. It does what GrabSEC looks for and nothing else:
//  - its binary is deleted after start (the scenario script does that),
//  - it keeps unanswered TCP connection attempts to the documentation
//    network 192.0.2.0/24 (TEST-NET-1, RFC 5737, never routed on the
//    internet) on the telnet port, like a scanner,
//  - one of them goes to an address the scenario lists as IOC.
// No data is sent, nothing is received. It exits after 10 minutes.
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define TARGETS 24

int main(void) {
    int fds[TARGETS];
    for (int i = 0; i < TARGETS; i++) fds[i] = -1;
    printf("started\n");
    fflush(stdout);
    time_t end = time(NULL) + 600;
    while (time(NULL) < end) {
        // reopen every round: an attempt stays in SYN-SENT for ~2 minutes
        for (int i = 0; i < TARGETS; i++) {
            if (fds[i] >= 0) close(fds[i]);
            fds[i] = socket(AF_INET, SOCK_STREAM, 0);
            if (fds[i] < 0) continue;
            fcntl(fds[i], F_SETFL, O_NONBLOCK);
            struct sockaddr_in a;
            memset(&a, 0, sizeof a);
            a.sin_family = AF_INET;
            a.sin_port = htons(23);
            char ip[32];
            snprintf(ip, sizeof ip, "192.0.2.%d", i + 1);
            inet_pton(AF_INET, ip, &a.sin_addr);
            connect(fds[i], (struct sockaddr *)&a, sizeof a);
        }
        sleep(30);
    }
    return 0;
}
