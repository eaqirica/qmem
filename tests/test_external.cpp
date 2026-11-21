#include <qmem/qmem.hpp>
#include <iostream>
#include <windows.h>

int main() {
    try {
        // Create a MemoryManager for the current process via OpenProcess
        HANDLE hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, GetCurrentProcessId());
        if (!hProcess) {
            std::cerr << "[-] Failed to open current process" << std::endl;
            return 1;
        }

        qmem::MemoryManager remote_mm(hProcess);

        std::cout << "[+] Testing External Pattern Scanning (on self)..." << std::endl;

        size_t alloc_size = 1024;
        void* ptr = remote_mm.Alloc(alloc_size, qmem::Protection::ReadWrite);
        if (!ptr) {
            std::cerr << "[-] Allocation failed!" << std::endl;
            return 1;
        }

        // Pattern: 48 8B 05 ?? ?? ?? ??
        // We'll write: 48 8B 05 AA BB CC DD
        uint8_t pattern_data[] = { 0x48, 0x8B, 0x05, 0xAA, 0xBB, 0xCC, 0xDD };
        size_t offset = 256;
        uint8_t* target_addr = static_cast<uint8_t*>(ptr) + offset;
        
        if (!remote_mm.Write(target_addr, pattern_data, sizeof(pattern_data))) {
            std::cerr << "[-] Write failed!" << std::endl;
            return 1;
        }

        std::string pattern_str = "48 8B 05 ?? ?? ?? ??";
        uintptr_t found_addr = remote_mm.FindPattern(reinterpret_cast<uintptr_t>(ptr), alloc_size, pattern_str);

        if (found_addr == 0) {
            std::cerr << "[-] Pattern not found!" << std::endl;
            return 1;
        }

        std::cout << "[+] Pattern found at: " << (void*)found_addr << std::endl;
        if (found_addr != reinterpret_cast<uintptr_t>(target_addr)) {
             std::cerr << "[-] Found address mismatch!" << std::endl;
             return 1;
        }

        remote_mm.Dealloc(ptr, alloc_size);
        CloseHandle(hProcess);
        std::cout << "[***] EXTERNAL PATTERN SCANNING TESTS PASSED [***]" << std::endl;

    } catch (const std::exception& e) {
        std::cerr << "[-] Exception: " << e.what() << std::endl;
        return 1;
    }

    return 0;
}
