#include <limits.h>
int main(int argc, char **argv) {
    (void)argv;
    volatile long long high = INT_MAX;
    volatile long long result = high + (long long)argc;
    return result == 0;
}
