// RC.02 Regression Fixture: >1,000 compiler-retained non-inlined functions (1,024 functions)
// Every function performs distinct arithmetic using its unique ID so ICF cannot fold them!
#include <cstdint>
#include <cstdio>

#define DEF_FN(ID) \
    __declspec(noinline) uint32_t wa_fn_##ID(uint32_t x) { \
        volatile uint32_t k = (uint32_t)(ID * 2654435761u + 17u); \
        return ((x ^ k) + (uint32_t)(ID * 13u + 5u)) ^ (x >> ((ID % 7) + 1)); \
    }

#define DEF_4(B)   DEF_FN(B##0) DEF_FN(B##1) DEF_FN(B##2) DEF_FN(B##3)
#define DEF_16(B)  DEF_4(B##0) DEF_4(B##1) DEF_4(B##2) DEF_4(B##3)
#define DEF_64(B)  DEF_16(B##0) DEF_16(B##1) DEF_16(B##2) DEF_16(B##3)
#define DEF_256(B) DEF_64(B##0) DEF_64(B##1) DEF_64(B##2) DEF_64(B##3)

DEF_256(1)
DEF_256(2)
DEF_256(3)
DEF_256(4)

using FnPtr = uint32_t (*)(uint32_t);

#define REF_FN(ID) &wa_fn_##ID,
#define REF_4(B)   REF_FN(B##0) REF_FN(B##1) REF_FN(B##2) REF_FN(B##3)
#define REF_16(B)  REF_4(B##0) REF_4(B##1) REF_4(B##2) REF_4(B##3)
#define REF_64(B)  REF_16(B##0) REF_16(B##1) REF_16(B##2) REF_16(B##3)
#define REF_256(B) REF_64(B##0) REF_64(B##1) REF_64(B##2) REF_64(B##3)

static const FnPtr g_table[1024] = {
    REF_256(1)
    REF_256(2)
    REF_256(3)
    REF_256(4)
};

int main() {
    uint32_t acc = 0x12345678u;
    for (int i = 0; i < 1024; ++i) {
        acc = g_table[i](acc);
    }
    std::printf("MANY_1024_ACC=%u\n", acc);
    return 0;
}
