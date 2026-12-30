// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Static guest for the shim tests. argv[1] selects the behavior; every mode first describes its
// startup on stdout.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

// Parses `[IP:]PORT`; IP defaults to 10.0.2.1, the gateway of the broker's private network.
static struct sockaddr_in endpoint(const char *text) {
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(0x0a000201)};
    const char *colon = strrchr(text, ':');
    if (colon) {
        char ip[INET_ADDRSTRLEN] = {0};
        size_t length = (size_t)(colon - text);
        if (length >= sizeof ip || inet_pton(AF_INET, memcpy(ip, text, length), &addr.sin_addr) != 1)
            exit(70);
        text = colon + 1;
    }
    addr.sin_port = htons(atoi(text));
    return addr;
}

static void describe(int argc, char **argv) {
    char cwd[256];
    printf("ids=%d,%d cwd=%s\n", (int)getuid(), (int)getgid(), getcwd(cwd, sizeof cwd) ? cwd : "?");
    for (int i = 0; i < argc; i++) printf("argv[%d]=[%s]\n", i, argv[i]);
    for (char **e = environ; *e; e++) printf("env=[%s]\n", *e);
    fflush(stdout);
}

// Copies stdin to stdout until its end; at a line `exit <status>`, exits with that status.
static int cat(void) {
    char line[256];
    while (fgets(line, sizeof line, stdin)) {
        if (strncmp(line, "exit ", 5) == 0) return atoi(line + 5);
        printf("line=[%.*s]\n", (int)strcspn(line, "\r\n"), line);
        fflush(stdout);
    }
    printf("eof\n");
    return 0;
}

static void on_signal(int signal) {
    char message[64];
    int length = snprintf(message, sizeof message, "caught %d\n", signal);
    if (write(1, message, (size_t)length)) {}
    if (signal == SIGTERM) _exit(7);
}

static void on_resize(int signal) {
    (void)signal;
    struct winsize size = {0};
    ioctl(0, TIOCGWINSZ, &size);
    char message[64];
    int length = snprintf(message, sizeof message, "resized %dx%d\n", size.ws_row, size.ws_col);
    if (write(1, message, (size_t)length)) {}
}

// Reports SIGHUP, SIGINT, SIGWINCH and SIGTERM (then exits 7), and describes its terminal, if any.
static int signals(void) {
    struct sigaction action = {.sa_handler = on_signal, .sa_flags = SA_RESTART};
    sigaction(SIGHUP, &action, NULL);
    sigaction(SIGINT, &action, NULL);
    sigaction(SIGTERM, &action, NULL);
    action.sa_handler = on_resize;
    sigaction(SIGWINCH, &action, NULL);
    struct winsize size = {0};
    ioctl(0, TIOCGWINSZ, &size);
    // Whether its terminal's name, as `/proc/self/fd/0` reports it, is that of its terminal: what
    // musl's `ttyname` checks, unlike glibc's, which falls back to searching `/dev/pts`.
    char name[256];
    ssize_t length = readlink("/proc/self/fd/0", name, sizeof name - 1);
    struct stat named_status, status;
    int named = length > 0 && (name[length] = 0, stat(name, &named_status) == 0) &&
                fstat(0, &status) == 0 && named_status.st_dev == status.st_dev &&
                named_status.st_ino == status.st_ino;
    // Descriptors other than its standard streams that are terminals, which would keep it open.
    int others = 0;
    for (int fd = 3; fd < 64; fd++) others += isatty(fd);
    printf("tty=%d%d%d named=%d others=%d foreground=%d size=%dx%d\n", isatty(0), isatty(1),
           isatty(2), named, others, tcgetpgrp(0) == getpgrp(), size.ws_row, size.ws_col);
    fflush(stdout);
    return cat();
}

int main(int argc, char **argv) {
    describe(argc, argv);
    const char *mode = argc > 1 ? argv[1] : "";
    if (strcmp(mode, "exit") == 0) {
        fprintf(stderr, "stderr\n");
        return argc > 2 ? atoi(argv[2]) : 0;
    }
    if (strcmp(mode, "cat") == 0) return cat();
    // Tries to kill process 1 (the container's init in its PID namespace, which drops signals it
    // has no handler for, or else the guest service), then waits for signals.
    if (strcmp(mode, "kill-service") == 0) {
        int sent = kill(1, SIGTERM) == 0 && kill(1, SIGINT) == 0 && kill(1, SIGHUP) == 0 &&
                   kill(1, SIGKILL) == 0;
        printf("sent %d\n", sent);
        fflush(stdout);
        for (;;) pause();
    }
    if (strcmp(mode, "signals") == 0) return signals();
    // Reports whether it sees the guest service's files or the containers' directory, which its
    // root hides, and whether `..` leads out of `/`; then, with argv[2], waits for signals.
    if (strcmp(mode, "root") == 0) {
        char hostname[65];
        if (gethostname(hostname, sizeof hostname) < 0) return 1;
        printf("hostname=%s\n", hostname);
        struct stat root, parent;
        if (stat("/", &root) < 0 || stat("/..", &parent) < 0) {
            perror("stat");
            return 1;
        }
        int up = root.st_dev != parent.st_dev || root.st_ino != parent.st_ino;
        printf("litebox=%d containers=%d up=%d\n", access("/.litebox", F_OK) == 0,
               access("/run/containers", F_OK) == 0, up);
        fflush(stdout);
        if (argc > 2) {
            for (;;) pause();
        }
        return 0;
    }
    // Sends the signal argv[3] to the process argv[2], as its PID namespace numbers it.
    if (strcmp(mode, "kill") == 0 && argc > 3) return kill(atoi(argv[2]), atoi(argv[3])) != 0;
    // Prints its PID and its parent's, as its PID namespace numbers them; then exits with
    // argv[2], or waits for signals.
    if (strcmp(mode, "pid") == 0) {
        printf("pid=%d ppid=%d\n", (int)getpid(), (int)getppid());
        fflush(stdout);
        if (argc > 2) return atoi(argv[2]);
        for (;;) pause();
    }
    // Forks a child that outlives this process, then waits for signals.
    if (strcmp(mode, "family") == 0) {
        if (fork() == 0) {
            printf("child\n");
            fflush(stdout);
        }
        for (;;) pause();
    }
    // Prints argv[2] numbered lines, then exits; with argv[3], from a child, as this exits.
    if (strcmp(mode, "lines") == 0) {
        if (argc > 3 && fork() != 0) return 0;
        for (int i = 0; i < atoi(argv[2]); i++) printf("line %d\n", i);
        return 0;
    }
    // Exits, leaving a child that keeps stdout: printing a line every argv[2] seconds, or never.
    if (strcmp(mode, "hold") == 0 && argc > 2) {
        if (fork() != 0) return 0;
        for (;;) {
            if (atoi(argv[2]) == 0) pause();
            sleep((unsigned)atoi(argv[2]));
            printf("tick\n");
            fflush(stdout);
        }
    }
    // Prints the target of the symlink argv[2], then the files that follow it.
    if (strcmp(mode, "read") == 0 && argc > 3) {
        char target[256];
        ssize_t length = readlink(argv[2], target, sizeof target - 1);
        if (length < 0) return 81;
        target[length] = '\0';
        printf("link=%s\n", target);
        for (int i = 3; i < argc; i++) {
            FILE *file = fopen(argv[i], "r");
            if (!file) return 82;
            int c;
            while ((c = fgetc(file)) != EOF) putchar(c);
            fclose(file);
        }
        return 0;
    }
    // Locks the file argv[2] exclusively and prints "locked": holding the lock if argv[3] is
    // "hold", else trying once through a read-only descriptor, printing "busy" if another holds it.
    if (strcmp(mode, "lock") == 0 && argc > 3) {
        int hold = strcmp(argv[3], "hold") == 0;
        int file = hold ? open(argv[2], O_RDWR | O_CREAT, 0666) : open(argv[2], O_RDONLY);
        if (file >= 0 && flock(file, hold ? LOCK_EX : LOCK_EX | LOCK_NB) == 0) {
            printf("locked\n");
            fflush(stdout);
            while (hold) pause();
            return 0;
        }
        printf("%s\n", errno == EWOULDBLOCK ? "busy" : strerror(errno));
        return 0;
    }
    // Removes the file argv[2]; on failure, prints why and exits 55.
    if (strcmp(mode, "unlink") == 0 && argc > 2) {
        if (unlink(argv[2]) == 0) return 0;
        printf("unlink: %s\n", strerror(errno));
        return 55;
    }
    // Listens on the Unix socket argv[2], then prints what its first client sends; on failure,
    // prints why and exits 53.
    if (strcmp(mode, "listen") == 0 && argc > 2) {
        struct sockaddr_un addr = {.sun_family = AF_UNIX};
        strncpy(addr.sun_path, argv[2], sizeof addr.sun_path - 1);
        int listener = socket(AF_UNIX, SOCK_STREAM, 0);
        const char *step = listener < 0                                              ? "socket"
                           : bind(listener, (struct sockaddr *)&addr, sizeof addr) ? "bind"
                           : listen(listener, 1)                                     ? "listen"
                                                                                     : NULL;
        if (step) {
            printf("%s: %s\n", step, strerror(errno));
            return 53;
        }
        printf("listening\n");
        fflush(stdout);
        int client = accept(listener, NULL, NULL);
        char message[64] = {0};
        step = client < 0                                        ? "accept"
               : read(client, message, sizeof message - 1) < 0 ? "read"
                                                               : NULL;
        if (step) {
            printf("%s: %s\n", step, strerror(errno));
            return 53;
        }
        printf("got=%s\n", message);
        return 0;
    }
    // Sends argv[3] to the Unix socket argv[2]; on failure, prints why and exits 54.
    if (strcmp(mode, "connect") == 0 && argc > 3) {
        struct sockaddr_un addr = {.sun_family = AF_UNIX};
        strncpy(addr.sun_path, argv[2], sizeof addr.sun_path - 1);
        int client = socket(AF_UNIX, SOCK_STREAM, 0);
        const char *step = client < 0                                              ? "socket"
                           : connect(client, (struct sockaddr *)&addr, sizeof addr) ? "connect"
                           : write(client, argv[3], strlen(argv[3])) < 0              ? "write"
                                                                                      : NULL;
        if (step) {
            printf("%s: %s\n", step, strerror(errno));
            return 54;
        }
        return 0;
    }
    // Writes argv[3] to the file argv[2]; on failure, prints why and exits 51.
    if (strcmp(mode, "write") == 0 && argc > 3) {
        FILE *file = fopen(argv[2], "w");
        if (file && fputs(argv[3], file) >= 0 && fclose(file) == 0) return 0;
        printf("write: %s\n", strerror(errno));
        return 51;
    }
    // Makes the directory argv[2]; on failure, prints why and exits 54.
    if (strcmp(mode, "mkdir") == 0 && argc > 2) {
        if (mkdir(argv[2], 0777) == 0) return 0;
        printf("mkdir: %s\n", strerror(errno));
        return 54;
    }
    // Opens the directory argv[2], then prints the file argv[3] relative to it.
    if (strcmp(mode, "readat") == 0 && argc > 3) {
        int dir = open(argv[2], O_RDONLY | O_DIRECTORY);
        int file = dir < 0 ? -1 : openat(dir, argv[3], O_RDONLY);
        if (file < 0) {
            printf("openat: %s\n", strerror(errno));
            return 52;
        }
        char content[256];
        ssize_t size = read(file, content, sizeof content);
        if (size < 0) return 53;
        printf("%.*s", (int)size, content);
        return 0;
    }
    // The test connects outbound first, then inbound, and expects each original destination back.
    if (strcmp(mode, "intercept") == 0) {
        int listeners[2];
        for (int i = 0; i < 2; i++) {
            struct sockaddr_in addr = endpoint(i ? "0.0.0.0:15006" : "127.0.0.1:15001");
            listeners[i] = socket(AF_INET, SOCK_STREAM, 0);
            if (bind(listeners[i], (struct sockaddr *)&addr, sizeof addr) || listen(listeners[i], 1))
                return 61;
        }
        dprintf(1, "listening\n");
        for (int i = 0; i < 2; i++) {
            int client = accept(listeners[i], NULL, NULL);
            struct sockaddr_in dst;
            socklen_t size = sizeof dst;
            if (client < 0 || getsockopt(client, SOL_IP, 80 /* SO_ORIGINAL_DST */, &dst, &size))
                return 62;
            char ping[4];
            if (!i && recv(client, ping, sizeof ping, MSG_WAITALL) != sizeof ping) return 63;
            dprintf(client, "%s:%d", inet_ntoa(dst.sin_addr), ntohs(dst.sin_port));
            close(client);
        }
        return 0;
    }
    // Listens on port 80, accepts one client, prints the accepted socket's local address, and
    // sends the client "hello".
    if (strcmp(mode, "serve") == 0) {
        struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(80)};
        int server = socket(AF_INET, SOCK_STREAM, 0);
        if (bind(server, (struct sockaddr *)&addr, sizeof addr) || listen(server, 1)) return 61;
        dprintf(1, "listening\n");
        int client = accept(server, NULL, NULL);
        socklen_t size = sizeof addr;
        if (client < 0 || getsockname(client, (struct sockaddr *)&addr, &size)) return 62;
        dprintf(1, "accepted at %s:%d\n", inet_ntoa(addr.sin_addr), ntohs(addr.sin_port));
        return write(client, "hello", 5) == 5 ? 0 : 63;
    }
    // Connects to an endpoint over TCP, sends "ping", and prints the reply.
    if (strcmp(mode, "tcp") == 0 && argc > 2) {
        struct sockaddr_in addr = endpoint(argv[2]);
        int client = socket(AF_INET, SOCK_STREAM, 0);
        if (connect(client, (struct sockaddr *)&addr, sizeof addr)) {
            printf("connect: %s\n", strerror(errno));
            return 71;
        }
        if (write(client, "ping", 4) != 4 || shutdown(client, SHUT_WR)) return 72;
        char reply[64];
        size_t size = 0;
        ssize_t got;
        while (size < sizeof reply && (got = read(client, reply + size, sizeof reply - size)) > 0)
            size += (size_t)got;
        // Until an orderly EOF, not a reset.
        if (got != 0) return 73;
        printf("tcp=[%.*s]\n", (int)size, reply);
        return 0;
    }
    // Connects to an endpoint, prints what it reads until EOF, then sends "ping".
    if (strcmp(mode, "tcp-server-first") == 0 && argc > 2) {
        struct sockaddr_in addr = endpoint(argv[2]);
        int client = socket(AF_INET, SOCK_STREAM, 0);
        if (connect(client, (struct sockaddr *)&addr, sizeof addr)) return 71;
        char reply[64];
        size_t size = 0;
        ssize_t got;
        while (size < sizeof reply && (got = read(client, reply + size, sizeof reply - size)) > 0)
            size += (size_t)got;
        if (got != 0) return 73;
        printf("tcp=[%.*s]\n", (int)size, reply);
        return write(client, "ping", 4) == 4 ? 0 : 72;
    }
    // Sends "ping" over a UDP socket connected to an endpoint, then prints the receive's error.
    if (strcmp(mode, "udp-connected") == 0 && argc > 2) {
        struct sockaddr_in addr = endpoint(argv[2]);
        int client = socket(AF_INET, SOCK_DGRAM, 0);
        if (connect(client, (struct sockaddr *)&addr, sizeof addr) || send(client, "ping", 4, 0) != 4)
            return 81;
        char reply[64];
        if (recv(client, reply, sizeof reply, 0) >= 0) return 82;
        printf("recv: %s\n", strerror(errno));
        return 0;
    }
    // Sends "ping" over UDP to a closed endpoint, then to another, from one socket, then prints
    // the reply.
    if (strcmp(mode, "udp-past-refused") == 0 && argc > 3) {
        int client = socket(AF_INET, SOCK_DGRAM, 0);
        for (int i = 2; i < 4; i++) {
            struct sockaddr_in addr = endpoint(argv[i]);
            if (sendto(client, "ping", 4, 0, (struct sockaddr *)&addr, sizeof addr) != 4) return 81;
        }
        char reply[64];
        ssize_t got = recv(client, reply, sizeof reply, 0);
        if (got < 0) return 82;
        printf("udp=[%.*s]\n", (int)got, reply);
        return 0;
    }
    // Sends a datagram of argv[3] bytes over UDP to the endpoint argv[2], then prints the length of
    // each reply, until none comes for a second after the first.
    if (strcmp(mode, "udp-size") == 0 && argc > 3) {
        static char datagram[65507];
        struct sockaddr_in addr = endpoint(argv[2]);
        size_t size = (size_t)atoi(argv[3]);
        int client = socket(AF_INET, SOCK_DGRAM, 0);
        if (size > sizeof datagram) return 94;
        memset(datagram, 'x', size);
        ssize_t sent = sendto(client, datagram, size, 0, (struct sockaddr *)&addr, sizeof addr);
        if (sent != (ssize_t)size) return 95;
        struct pollfd ready = {.fd = client, .events = POLLIN};
        for (int wait = -1; poll(&ready, 1, wait) == 1; wait = 1000) {
            ssize_t got = recv(client, datagram, sizeof datagram, 0);
            if (got < 0) return 96;
            printf("udp=%zd\n", got);
        }
        return 0;
    }
    // Binds UDP port 53, prints "listening", echoes one datagram, and exits: the reply may still
    // wait for the gateway's MAC address.
    if (strcmp(mode, "udp-serve") == 0) {
        static char datagram[65507];
        struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(53)};
        int server = socket(AF_INET, SOCK_DGRAM, 0);
        if (bind(server, (struct sockaddr *)&addr, sizeof addr)) return 91;
        dprintf(1, "listening\n");
        socklen_t size = sizeof addr;
        ssize_t got =
            recvfrom(server, datagram, sizeof datagram, 0, (struct sockaddr *)&addr, &size);
        if (got < 0) return 92;
        ssize_t sent = sendto(server, datagram, (size_t)got, 0, (struct sockaddr *)&addr, size);
        return sent == got ? 0 : 93;
    }
    // Sends "ping" over UDP to each endpoint, from one socket, then prints each reply.
    if (strcmp(mode, "udp") == 0 && argc > 2) {
        int client = socket(AF_INET, SOCK_DGRAM, 0);
        for (int i = 2; i < argc; i++) {
            struct sockaddr_in addr = endpoint(argv[i]);
            if (sendto(client, "ping", 4, 0, (struct sockaddr *)&addr, sizeof addr) != 4) return 81;
        }
        for (int i = 2; i < argc; i++) {
            char reply[64];
            struct sockaddr_in from;
            socklen_t length = sizeof from;
            ssize_t got = recvfrom(client, reply, sizeof reply, 0, (struct sockaddr *)&from, &length);
            if (got < 0) return 82;
            printf("udp=[%.*s] from %d\n", (int)got, reply, ntohs(from.sin_port));
        }
        return 0;
    }
    for (;;) pause();
}
