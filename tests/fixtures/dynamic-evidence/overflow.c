#include <limits.h>
int main(int argc, char **argv) {
    (void)argv;
    volatile int high = INT_MAX;
    volatile int result = high + argc;
    return result == 0;
}
