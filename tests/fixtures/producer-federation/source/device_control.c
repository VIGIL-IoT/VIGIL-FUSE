#include <string.h>

/* Synthetic input only. This fixture is never compiled or executed. */
void copy_request(char *out, const char *request) {
    strcpy(out, request);
}
