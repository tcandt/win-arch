// Win-Arch 3.1 Owned Ground-Truth Native C++ Benchmark Fixture
// Covers: arithmetic, branches, switch, nested loops, recursion, function pointers,
// callbacks, structs, classes, virtual methods, single/multiple inheritance,
// constructors/destructors, exceptions, templates, STL, exports, and Windows API imports.

#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <stdexcept>
#include <vector>

struct PacketHeader {
    uint32_t magic;
    uint16_t kind;
    uint16_t length;
};

using TransformCallback = uint32_t (*)(uint32_t, uint32_t);

template <typename T>
__declspec(noinline) T clamp_value(T v, T lo, T hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

__declspec(noinline) extern "C" __declspec(dllexport) uint32_t wa_bench_arithmetic(uint32_t a, uint32_t b) {
    uint32_t x = (a ^ 0x5A5A1234u) + (b * 3u);
    return (x << 3) | (x >> 29);
}

__declspec(noinline) extern "C" __declspec(dllexport) int wa_bench_switch_dispatch(int code, int v) {
    switch (code) {
        case 1: return v + 11;
        case 2: return v * 5 - 3;
        case 3: return (v ^ 0xFF) + 7;
        case 4: return clamp_value<int>(v, 0, 100);
        default: return -1;
    }
}

__declspec(noinline) extern "C" __declspec(dllexport) uint32_t wa_bench_nested_loops(int rows, int cols) {
    uint32_t acc = 17;
    for (int r = 0; r < rows; ++r) {
        for (int c = 0; c < cols; ++c) {
            acc = (acc * 31u) ^ static_cast<uint32_t>((r + 1) * (c + 3));
        }
    }
    return acc;
}

__declspec(noinline) extern "C" __declspec(dllexport) uint32_t wa_bench_fibonacci(uint32_t n) {
    if (n <= 1) return n;
    return wa_bench_fibonacci(n - 1) + wa_bench_fibonacci(n - 2);
}

__declspec(noinline) uint32_t wa_bench_apply_callback(uint32_t a, uint32_t b, TransformCallback cb) {
    if (!cb) return 0;
    return cb(a, b) ^ 0x1337u;
}

class IProcessor {
public:
    virtual ~IProcessor() = default;
    virtual uint32_t process(uint32_t input) const = 0;
    virtual const char* tag() const = 0;
};

class IAuditable {
public:
    virtual ~IAuditable() = default;
    virtual uint32_t audit_code() const = 0;
};

class BaseEngine : public IProcessor {
protected:
    uint32_t seed_;
public:
    explicit BaseEngine(uint32_t seed) : seed_(seed) {}
    ~BaseEngine() override = default;
    __declspec(noinline) uint32_t process(uint32_t input) const override {
        return wa_bench_arithmetic(input, seed_);
    }
    __declspec(noinline) const char* tag() const override { return "BaseEngine"; }
};

class CryptoEngine : public BaseEngine, public IAuditable {
    uint32_t rounds_;
public:
    CryptoEngine(uint32_t seed, uint32_t rounds) : BaseEngine(seed), rounds_(rounds) {}
    ~CryptoEngine() override = default;
    __declspec(noinline) uint32_t process(uint32_t input) const override {
        uint32_t val = BaseEngine::process(input);
        for (uint32_t i = 0; i < rounds_; ++i) {
            val = ((val << 5) ^ (val >> 3)) + (i * 0x9E3779B9u);
        }
        return val;
    }
    __declspec(noinline) const char* tag() const override { return "CryptoEngine"; }
    __declspec(noinline) uint32_t audit_code() const override { return seed_ ^ rounds_; }
};

__declspec(noinline) uint32_t wa_bench_exception_flow(int trigger) {
    try {
        if (trigger < 0) {
            throw std::runtime_error("negative_trigger");
        }
        return static_cast<uint32_t>(trigger * 7 + 1);
    } catch (const std::exception&) {
        return 0xDEADu;
    }
}

int main() {
    PacketHeader hdr{0x57413331u, 2, 16};
    std::vector<uint32_t> values = {10, 20, 30, 40};
    uint32_t total = 0;
    for (uint32_t v : values) {
        total += wa_bench_apply_callback(v, hdr.length, &wa_bench_arithmetic);
    }

    CryptoEngine engine(42, 4);
    const IProcessor* proc = &engine;
    const IAuditable* aud = &engine;

    uint32_t r_proc = proc->process(total);
    uint32_t r_sw = static_cast<uint32_t>(wa_bench_switch_dispatch(3, 55));
    uint32_t r_loop = wa_bench_nested_loops(4, 5);
    uint32_t r_fib = wa_bench_fibonacci(10);
    uint32_t r_exc = wa_bench_exception_flow(-1);
    DWORD pid = GetCurrentProcessId();
    DWORD tick = GetTickCount();

    std::printf(
        "WINARCH_BENCH tag=%s proc=%u audit=%u sw=%u loop=%u fib=%u exc=%u pid_nonzero=%d tick_ok=%d\n",
        proc->tag(), r_proc, aud->audit_code(), r_sw, r_loop, r_fib, r_exc,
        pid != 0 ? 1 : 0, tick >= 0 ? 1 : 0
    );
    return 0;
}
