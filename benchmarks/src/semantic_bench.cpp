// FQ.07 Comprehensive Decompiler Semantic Accuracy Benchmark Fixture
// Covers all 11 semantic categories:
// 1. Arithmetic, 2. Bitwise, 3. Signed/Unsigned comparisons, 4. Conditional branches,
// 5. Switch statements, 6. Loops, 7. Structure operations, 8. Function pointers,
// 9. Virtual methods, 10. Floating-point operations, 11. Buffer operations.
#include <cstdint>
#include <cstdio>

struct BenchItem {
    uint32_t id;      // offset 0
    int32_t weight;   // offset 4
    uint16_t flags;   // offset 8
    uint16_t count;   // offset 10
};

using PairOp = uint32_t (*)(uint32_t, uint32_t);

__declspec(noinline) static uint32_t fn_xor_add(uint32_t a, uint32_t b) {
    return (a ^ 0xA5A55A5Au) + b;
}

__declspec(noinline) static uint32_t fn_mul_shift(uint32_t a, uint32_t b) {
    return ((a * 7u) ^ (b >> 2)) + 19u;
}

class SemanticBase {
protected:
    uint32_t key_;
public:
    explicit SemanticBase(uint32_t k) : key_(k) {}
    virtual ~SemanticBase() = default;
    __declspec(noinline) virtual uint32_t eval(uint32_t x) const { return x ^ key_; }
};

class SemanticDerived : public SemanticBase {
    uint32_t salt_;
public:
    SemanticDerived(uint32_t k, uint32_t s) : SemanticBase(k), salt_(s) {}
    __declspec(noinline) uint32_t eval(uint32_t x) const override {
        return ((x + key_) * 3u) ^ salt_;
    }
};

// 1. Arithmetic
extern "C" __declspec(dllexport) __declspec(noinline)
uint32_t sb_arith_ops(uint32_t a, uint32_t b) {
    uint32_t sum = a + b * 5u;
    uint32_t diff = sum - (a >> 1);
    uint32_t denom = (b & 7u) + 1u;
    return (diff / denom) + (sum % denom);
}

// 2. Bitwise operations
extern "C" __declspec(dllexport) __declspec(noinline)
uint32_t sb_bitwise_ops(uint32_t x, uint32_t shift) {
    uint32_t s = shift & 31u;
    uint32_t rot = (s == 0u) ? x : ((x << s) | (x >> (32u - s)));
    return (rot ^ 0x55AA00FFu) & ~0x00000F00u;
}

// 3. Signed vs Unsigned comparisons
extern "C" __declspec(dllexport) __declspec(noinline)
int32_t sb_signed_cmp(int32_t a, int32_t b) {
    if (a < b) return -1;
    if (a > b) return 1;
    return 0;
}

extern "C" __declspec(dllexport) __declspec(noinline)
uint32_t sb_unsigned_cmp(uint32_t a, uint32_t b) {
    if (a < b) return 10u;
    if (a > b) return 20u;
    return 30u;
}

// 4. Conditional branches
extern "C" __declspec(dllexport) __declspec(noinline)
int32_t sb_branch_classify(int32_t x, int32_t y) {
    if (x < 0) {
        return (y >= 0) ? (x + y) : (x - y);
    }
    if (x == 0) {
        return y * 2;
    }
    return (x > y) ? (x - y + 10) : (y - x + 20);
}

// 5. Switch statements
extern "C" __declspec(dllexport) __declspec(noinline)
int32_t sb_switch_calc(int32_t op, int32_t a, int32_t b) {
    switch (op) {
        case 0: return a + b;
        case 1: return a - b;
        case 2: return a * b;
        case 3: return a ^ b;
        case 4: return (a << 2) + b;
        case 5: return (b != 0) ? (a / b) : -999;
        default: return -1;
    }
}

// 6. Loops
extern "C" __declspec(dllexport) __declspec(noinline)
uint32_t sb_loop_sum(uint32_t n, uint32_t seed) {
    uint32_t acc = seed;
    for (uint32_t i = 1; i <= n; ++i) {
        acc = (acc * 17u) ^ (i + (acc >> 3));
    }
    return acc;
}

// 7. Structure operations
extern "C" __declspec(dllexport) __declspec(noinline)
int32_t sb_struct_eval(const BenchItem* item) {
    if (!item) return -1;
    int32_t base = (int32_t)item->id + item->weight * (int32_t)item->count;
    if (item->flags & 1u) {
        base ^= 0x1234;
    }
    return base;
}

// 8. Function pointers
extern "C" __declspec(dllexport) __declspec(noinline)
uint32_t sb_apply_fnptr(uint32_t a, uint32_t b, int32_t mode) {
    PairOp table[2] = { &fn_xor_add, &fn_mul_shift };
    PairOp chosen = table[(mode & 1) ? 1 : 0];
    return chosen(a, b) ^ 0x1111u;
}

// 9. Virtual methods
extern "C" __declspec(dllexport) __declspec(noinline)
uint32_t sb_virtual_dispatch(uint32_t seed, uint32_t x, int32_t derived) {
    SemanticBase base(seed);
    SemanticDerived der(seed, seed ^ 0x77u);
    const SemanticBase* obj = derived ? static_cast<const SemanticBase*>(&der) : &base;
    return obj->eval(x);
}

// 10. Floating-point operations (deterministic bit-pattern return via scaled integer or double)
extern "C" __declspec(dllexport) __declspec(noinline)
int32_t sb_float_ops(double a, double b) {
    double r = (a * 1.5) + (b * 0.25) - 2.0;
    return (int32_t)(r * 100.0);
}

// 11. Buffer operations
extern "C" __declspec(dllexport) __declspec(noinline)
uint32_t sb_buffer_crc_xor(const uint8_t* buf, uint32_t len, uint8_t key) {
    if (!buf) return 0u;
    uint32_t h = 0x811C9DC5u;
    for (uint32_t i = 0; i < len; ++i) {
        uint8_t b = (uint8_t)(buf[i] ^ key);
        h = (h ^ b) * 16777619u;
    }
    return h;
}

int main() {
    BenchItem item{42u, -5, 1u, 3u};
    const uint8_t buf[4] = {0x10, 0x20, 0x30, 0x40};
    std::printf(
        "SEMANTIC_BENCH=%u,%u,%d,%u,%d,%d,%u,%d,%u,%u,%d,%u\n",
        sb_arith_ops(10u, 16u),
        sb_bitwise_ops(0x12345678u, 5u),
        sb_signed_cmp(-5, 3),
        sb_unsigned_cmp(0xFFFFFFFB, 3u),
        sb_branch_classify(-4, 9),
        sb_switch_calc(3, 12, 7),
        sb_loop_sum(5u, 7u),
        sb_struct_eval(&item),
        sb_apply_fnptr(10u, 20u, 1),
        sb_virtual_dispatch(9u, 15u, 1),
        sb_float_ops(4.0, 8.0),
        sb_buffer_crc_xor(buf, 4u, 0x5Au)
    );
    return 0;
}
