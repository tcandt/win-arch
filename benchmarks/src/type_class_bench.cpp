// FQ.04 Type & C++ Class Recovery Benchmark Fixture
// Covers: single/multiple/virtual inheritance, abstract interfaces, virtual methods,
// overloaded methods, non-trivial constructors/destructors, parameter widths, signedness,
// pointers, struct field offsets, fixed arrays, and calling conventions.
#include <cstdint>
#include <cstdio>
#include <cstring>

#pragma pack(push, 1)
struct TelemetryPacket {
    uint32_t magic;       // offset 0
    uint8_t flags;        // offset 4
    uint16_t port;        // offset 5
    int32_t delta;        // offset 7
    uint64_t timestamp;   // offset 11
    uint32_t buckets[4];  // offset 19 (16 bytes)
};
#pragma pack(pop)

class IStreamNode {
public:
    virtual ~IStreamNode() = default;
    virtual uint32_t node_tag() const = 0;
};

class IConfigurable {
public:
    virtual ~IConfigurable() = default;
    virtual int32_t configure(uint16_t port, uint8_t mode) = 0;
};

class BasePipeline : public virtual IStreamNode {
protected:
    uint32_t id_;
    uint32_t history_[4];
public:
    __declspec(noinline) explicit BasePipeline(uint32_t id) : id_(id) {
        for (int i = 0; i < 4; ++i) history_[i] = id + (uint32_t)i;
    }
    __declspec(noinline) ~BasePipeline() override {
        history_[0] = 0;
    }
    virtual uint32_t process_item(uint32_t v) const = 0;
    // Overloaded methods
    __declspec(noinline) int32_t scale(int32_t v) const { return v * 3 + (int32_t)id_; }
    __declspec(noinline) uint64_t scale(uint64_t v, uint8_t shift) const { return (v << (shift & 7u)) ^ id_; }
};

class SecureChannel : public BasePipeline, public IConfigurable {
    uint16_t port_;
    uint8_t mode_;
    volatile uint32_t audit_state_;
public:
    __declspec(noinline) SecureChannel(uint32_t id, uint16_t port)
        : BasePipeline(id), port_(port), mode_(1), audit_state_(id ^ port) {}
    __declspec(noinline) ~SecureChannel() override {
        audit_state_ = 0xDEADBEEFu;
    }
    __declspec(noinline) uint32_t node_tag() const override { return id_ ^ 0xA5A5u; }
    __declspec(noinline) int32_t configure(uint16_t port, uint8_t mode) override {
        port_ = port;
        mode_ = mode;
        return (int32_t)(port_ + mode_);
    }
    __declspec(noinline) uint32_t process_item(uint32_t v) const override {
        return (v ^ history_[1]) + port_ + mode_;
    }
};

extern "C" __declspec(dllexport) __declspec(noinline)
uint64_t __cdecl tc_inspect_packet(const TelemetryPacket* pkt, int32_t bias, uint8_t scale) {
    if (!pkt) return 0;
    int64_t adj = (int64_t)pkt->delta + (int64_t)bias;
    uint64_t sum = pkt->magic + pkt->port + pkt->flags + pkt->timestamp + pkt->buckets[2];
    return (uint64_t)((int64_t)sum + (adj * (int64_t)scale));
}

#ifdef _M_IX86
extern "C" __declspec(dllexport) __declspec(noinline)
uint32_t __stdcall tc_stdcall_fold(uint16_t a, int16_t b, uint8_t c) {
    return ((uint32_t)a << 8) ^ (uint32_t)((int32_t)b * (int32_t)c);
}
#endif

int main() {
    TelemetryPacket pkt{};
    pkt.magic = 0x57415443u;
    pkt.flags = 0x05u;
    pkt.port = 8443u;
    pkt.delta = -12;
    pkt.timestamp = 1700000000ULL;
    pkt.buckets[0] = 1; pkt.buckets[1] = 2; pkt.buckets[2] = 99; pkt.buckets[3] = 4;

    SecureChannel ch(11, 443);
    IStreamNode* node = &ch;
    IConfigurable* cfg = &ch;
    int32_t cfg_r = cfg->configure(9000, 3);
    uint64_t pkt_r = tc_inspect_packet(&pkt, -5, 4);
    int32_t s1 = ch.scale(-7);
    uint64_t s2 = ch.scale(100ULL, 2);
#ifdef _M_IX86
    uint32_t sc = tc_stdcall_fold(120, -4, 3);
#else
    uint32_t sc = 0;
#endif
    std::printf("TYPE_CLASS=%u,%d,%llu,%d,%llu,%u\n",
                node->node_tag(), cfg_r, (unsigned long long)pkt_r, s1, (unsigned long long)s2, sc);
    return 0;
}
