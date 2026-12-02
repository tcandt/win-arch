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

#define CALL_FN(ID) acc = wa_fn_##ID(acc);
#define CALL_4(B)   CALL_FN(B##0) CALL_FN(B##1) CALL_FN(B##2) CALL_FN(B##3)
#define CALL_16(B)  CALL_4(B##0) CALL_4(B##1) CALL_4(B##2) CALL_4(B##3)
#define CALL_64(B)  CALL_16(B##0) CALL_16(B##1) CALL_16(B##2) CALL_16(B##3)
#define CALL_256(B) CALL_64(B##0) CALL_64(B##1) CALL_64(B##2) CALL_64(B##3)

int main() {
    uint32_t acc = 0x12345678u;
    CALL_256(1)
    CALL_256(2)
    CALL_256(3)
    CALL_256(4)
    std::printf("MANY_1024_ACC=%u\n", acc);
    return 0;
}
