#include <stddef.h>
#include <stdint.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    volatile unsigned int total = 0;
    for (size_t i = 0; i < size; i++) total += data[i];
    return 0;
}
