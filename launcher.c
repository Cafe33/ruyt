/* Native launcher with embedded RU-YT Python source. Python 3 is a runtime dependency. */
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include "embedded_source.h"

int main(int argc, char **argv) {
    char **args = calloc((size_t)argc + 4u, sizeof(*args));
    if (!args) { fputs("RU-YT: allocation failed\n", stderr); return 1; }
    args[0] = "python3";
    args[1] = "-I";
    args[2] = "-c";
    args[3] = (char *)ruyt_source;
    for (int i=1; i<argc; ++i) args[i+3] = argv[i];
    execvp(args[0], args);
    fprintf(stderr, "RU-YT requires Python 3: %s\n", strerror(errno));
    free(args);
    return 127;
}
