// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// As litebox.init, which takes no arguments: executes the command line in `<own path>.args`, each
// argument ended by a NUL, staying process 1.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    (void)argc;
    char path[4096];
    snprintf(path, sizeof path, "%s.args", argv[0]);
    FILE *file = fopen(path, "r");
    if (file == NULL) {
        perror(path);
        return 127;
    }
    char *text = NULL;
    size_t length = 0, capacity = 0;
    for (int c; (c = getc(file)) != EOF;) {
        if (length == capacity) {
            capacity = capacity ? 2 * capacity : 4096;
            text = realloc(text, capacity);
            if (text == NULL) {
                perror("realloc");
                return 127;
            }
        }
        text[length++] = (char)c;
    }
    fclose(file);
    if (length == 0 || text[length - 1] != '\0') {
        fprintf(stderr, "%s: no NUL-ended command line\n", path);
        return 127;
    }
    size_t count = 0;
    for (size_t i = 0; i < length; i++) {
        count += text[i] == '\0';
    }
    char **args = calloc(count + 1, sizeof *args);
    if (args == NULL) {
        perror("calloc");
        return 127;
    }
    for (size_t i = 0, start = 0; start < length; start += strlen(text + start) + 1) {
        args[i++] = text + start;
    }
    execv(args[0], args);
    perror(args[0]);
    return 127;
}
