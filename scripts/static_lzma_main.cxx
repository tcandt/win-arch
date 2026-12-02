// Restricted driver: only the reviewed upstream static decompressor and OEP heuristic.
#include "../tools/vmp-unpacker-cpp/module/decompression.hxx"
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <vector>
#include <string>
#include <cctype>

// Match upstream oep.cxx's section-name helper without linking its runtime/lifter.
bool is_vm_section_name(const char* name) {
    std::string value(name);
    for (char& character : value)
        character = static_cast<char>(std::tolower(static_cast<unsigned char>(character)));
    return value.rfind(".vmp", 0) == 0 || value == ".be0" || value == ".be1" || value == ".byted";
}

int main(int argc, char** argv) {
    if (argc != 3) {
        std::cerr << "usage: static-lzma.exe <input PE> <new output PE>\n";
        return 2;
    }
    try {
        std::ifstream input(argv[1], std::ios::binary | std::ios::ate);
        if (!input || input.tellg() < 64 || input.tellg() > 128 * 1024 * 1024)
            throw std::runtime_error("Input missing or outside 128 MiB budget");
        input.seekg(0);
        std::vector<std::uint8_t> data((std::istreambuf_iterator<char>(input)), {});
        std::ifstream existing(argv[2], std::ios::binary);
        if (existing) throw std::runtime_error("Output exists; preserved");
        const auto unpacked = unpack_pe(data);
        if (unpacked.empty()) throw std::runtime_error("No decompressed image");
        std::ofstream output(argv[2], std::ios::binary);
        output.write(reinterpret_cast<const char*>(unpacked.data()), unpacked.size());
        if (!output) throw std::runtime_error("Output write failed");
        std::cout << "static decompression output: " << unpacked.size()
                  << " bytes; IAT not reconstructed; OEP is upstream heuristic\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
