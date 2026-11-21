#include <qmem/qmem.hpp>
#include <iostream>
#include <cassert>

int main() {
    try {
        qmem::MemoryManager mm;

        std::cout << "[+] Testing Pattern Scanning..." << std::endl;

        size_t alloc_size = 1024;
        void* ptr = mm.Alloc(alloc_size, qmem::Protection::ReadWrite);
        if (!ptr) {
            std::cerr << "[-] Allocation failed!" << std::endl;
            return 1;
        }

        // Pattern: DE AD BE EF ?? CA FE
        // We'll write it into the middle of the buffer
        uint8_t pattern_data[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0xCA, 0xFE };
        size_t offset = 512;
        uint8_t* target_addr = static_cast<uint8_t*>(ptr) + offset;
        
        if (!mm.Write(target_addr, pattern_data, sizeof(pattern_data))) {
            std::cerr << "[-] Write failed!" << std::endl;
            return 1;
        }

        // Test with wildcard
        std::string pattern_str = "DE AD BE EF ?? CA FE";
        uintptr_t found_addr = mm.FindPattern(reinterpret_cast<uintptr_t>(ptr), alloc_size, pattern_str);

        if (found_addr == 0) {
            std::cerr << "[-] Pattern not found!" << std::endl;
            return 1;
        }

        std::cout << "[+] Pattern found at: " << (void*)found_addr << std::endl;
        assert(found_addr == reinterpret_cast<uintptr_t>(target_addr));

        // Test with no match
        std::string bad_pattern = "AA BB CC DD";
        uintptr_t not_found = mm.FindPattern(reinterpret_cast<uintptr_t>(ptr), alloc_size, bad_pattern);
        if (not_found != 0) {
            std::cerr << "[-] Expected pattern not to be found!" << std::endl;
            return 1;
        }
        std::cout << "[+] Bad pattern correctly not found." << std::endl;

        mm.Dealloc(ptr, alloc_size);
        std::cout << "[***] PATTERN SCANNING TESTS PASSED [***]" << std::endl;

    } catch (const std::exception& e) {
        std::cerr << "[-] Exception: " << e.what() << std::endl;
        return 1;
    }

    return 0;
}
