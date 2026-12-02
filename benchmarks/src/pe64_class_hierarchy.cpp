// RC.05 PE64 C++ Class Hierarchy Benchmark Fixture
// Covers: abstract interface, single inheritance, multiple inheritance, virtual inheritance,
// concrete derived class, RTTI-enabled (/GR) and RTTI-disabled (/GR-) builds.
#include <cstdint>
#include <cstdio>

class ICoreNode {
public:
    virtual ~ICoreNode() = default;
    virtual uint32_t node_id() const = 0;
};

class ISerializable {
public:
    virtual ~ISerializable() = default;
    virtual uint32_t checksum() const = 0;
};

class AbstractWorker : public virtual ICoreNode {
protected:
    uint32_t base_tag_;
public:
    explicit AbstractWorker(uint32_t t) : base_tag_(t) {}
    virtual uint32_t execute(uint32_t v) const = 0;
};

class NetworkWorker : public AbstractWorker, public ISerializable {
    uint32_t port_;
public:
    NetworkWorker(uint32_t t, uint32_t p) : AbstractWorker(t), port_(p) {}
    __declspec(noinline) uint32_t node_id() const override { return base_tag_ ^ 0x100u; }
    __declspec(noinline) uint32_t execute(uint32_t v) const override { return (v + port_) ^ base_tag_; }
    __declspec(noinline) uint32_t checksum() const override { return port_ * 31u + base_tag_; }
};

class StorageWorker : public AbstractWorker {
    uint32_t capacity_;
public:
    StorageWorker(uint32_t t, uint32_t cap) : AbstractWorker(t), capacity_(cap) {}
    __declspec(noinline) uint32_t node_id() const override { return base_tag_ ^ 0x200u; }
    __declspec(noinline) uint32_t execute(uint32_t v) const override { return (v ^ capacity_) + base_tag_; }
};

int main() {
    NetworkWorker nw(7, 8080);
    StorageWorker sw(9, 4096);
    const ICoreNode* n1 = &nw;
    const ISerializable* s1 = &nw;
    const AbstractWorker* w2 = &sw;
    std::printf("PE64_RTTI=%u,%u,%u,%u\n", n1->node_id(), nw.execute(42), s1->checksum(), w2->execute(11));
    return 0;
}
