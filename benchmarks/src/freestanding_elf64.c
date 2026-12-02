// RC.09 Freestanding ELF64 Linux x86-64 Fixture (zero external libc required)
// Compiled with: clang --target=x86_64-unknown-linux-gnu -ffreestanding -nostdlib -O2
#include <stdint.h>

__attribute__((noinline)) uint32_t elf_compute_hash(uint32_t seed, uint32_t n) {
    uint32_t acc = seed ^ 0x811C9DC5u;
    for (uint32_t i = 0; i < n; ++i) {
        acc = (acc * 16777619u) ^ (i + 7u);
    }
    return acc;
}

__attribute__((noinline)) int elf_dispatch(int mode, int val) {
    switch (mode) {
        case 1: return val * 3 + 5;
        case 2: return (val ^ 0x55) - 1;
        default: return val + 1;
    }
}

void _start(void) {
    volatile uint32_t h = elf_compute_hash(42u, 16u);
    volatile int d = elf_dispatch(1, (int)h);
    (void)d;
    __asm__ volatile ("mov $60, %%rax; xor %%rdi, %%rdi; syscall" ::: "rax", "rdi");
}
