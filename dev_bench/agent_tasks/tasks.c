// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Each command gets a new process, with a common working directory and environment.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static uint64_t now(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) abort();
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}

static int task(const char *name, char *const args[]) {
    char *env[] = {"HOME=/tmp", "PATH=/usr/bin:/bin", "LC_ALL=C", "GIT_OPTIONAL_LOCKS=0", NULL};
    printf("BEGIN %s\n", name);
    uint64_t start = now();
    pid_t pid = vfork();
    if (pid == 0) {
        execve(args[0], args, env);
        _exit(127);
    }
    int status;
    if (pid < 0 || waitpid(pid, &status, 0) != pid) abort();
    printf("END %s %lu %d\n", name, now() - start, status);
    return status != 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc != 1) return 1;
    const char *suffix = strchr(argv[0], '-');
    const char *selection = suffix ? suffix + 1 : "suite";
    int mounted = !strncmp(argv[0], "/mounted", 8);
    if (chdir(mounted ? "/workspace" : "/source")) {
        perror("workspace");
        return 1;
    }
    if (!strcmp(selection, "edit")) {
        // Fixed outputs, never a guest-supplied list of paths. A local overlay
        // disappears on shutdown, so return those bytes through the console.
        return task("edit", (char *[]){"/usr/bin/python3", "-I", "-S", "-B", "-c",
            "import sys\n"
            "for i in range(32):\n"
            " p = 'output%02d' % i\n"
            " with open(p) as f: data = f.read().replace('before', 'after!')\n"
            " with open(p, 'w') as f: f.write(data)\n"
            " if sys.argv[1] == 'export':\n"
            "  with open(p) as f: print(f.read(), end='')\n"
            "print('edit-ok')", mounted ? "direct" : "export", NULL});
    }
    struct command { const char *name; char *args[10]; } commands[] = {
        {"shell", {"/bin/sh", "-c", "echo shell-ok"}},
        {"python", {"/usr/bin/python3", "-I", "-S", "-B", "-c",
            "import json, pathlib, re; print(json.dumps([pathlib.Path('README').read_text().strip()]))"}},
        {"startup", {"/usr/bin/python3", "-I", "-S", "-B", "-c", "print('python-ok')"}},
        {"git", {"/usr/bin/git", "-c", mounted ? "safe.directory=/workspace" : "safe.directory=/source",
            "status", "--porcelain=v1"}},
        {"search", {"/usr/bin/rg", "--no-config", "--no-ignore", "-j1", "-l", "pub fn ", "litebox"}},
    };
    int failures = 0, ran = 0;
    int passes = suffix ? 1 : 2;
    if (!strcmp(selection, "repeat")) {
        passes = 3;
        selection = "suite";
    }
    for (int i = 0; i < passes; i++) {
        for (size_t j = 0; j < sizeof(commands) / sizeof(commands[0]); j++) {
            if (strcmp(selection, "suite") && strcmp(selection, commands[j].name)) continue;
            failures += task(commands[j].name, commands[j].args);
            ran++;
        }
    }
    return !ran || failures != 0;
}
