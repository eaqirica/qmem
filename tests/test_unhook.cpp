#include <qmem/qmem.hpp>
#include <iostream>
#include <cstring>
#include <vector>
#include <fstream>
#include <string>

static int g_failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        std::cerr << "[-] FAIL: " << (msg) << std::endl; \
        ++g_failures; \
    } else { \
        std::cout << "[+] " << (msg) << std::endl; \
    } \
} while (0)

int main() {
    try {
        qmem::Logger::Instance().setConsoleEnabled(false);
        qmem::Logger::Instance().setLevel(qmem::LogLevel::Warn);

        std::cout << "[*] UnhookNtdll tests" << std::endl;
        qmem::MemoryManager mm;

        // Resolve a low-traffic Nt* export and corrupt its prologue
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        CHECK(ntdll != nullptr, "GetModuleHandle ntdll");
        void* target = reinterpret_cast<void*>(GetProcAddress(ntdll, "NtDrawText"));
        if (!target) {
            target = reinterpret_cast<void*>(GetProcAddress(ntdll, "NtQueryIntervalProfile"));
        }
        CHECK(target != nullptr, "resolved Nt export to patch");
        if (!target) return 1;

        uint8_t before[16]{};
        CHECK(mm.Read(target, before, sizeof(before)), "read original prologue");

        uint8_t junk[16];
        std::memset(junk, 0xCC, sizeof(junk));
        uint32_t oldProt = 0;
        CHECK(mm.Protect(target, sizeof(junk), qmem::Protection::ExecuteReadWrite, &oldProt),
              "make export writable");
        CHECK(mm.Write(target, junk, sizeof(junk)), "write INT3 junk prologue");

        uint8_t hooked[16]{};
        CHECK(mm.Read(target, hooked, sizeof(hooked)), "read hooked prologue");
        CHECK(std::memcmp(hooked, junk, sizeof(junk)) == 0, "prologue is corrupted");

        auto unhook = mm.UnhookNtdllEx();
        CHECK(unhook.ok(), "UnhookNtdllEx succeeds");
        if (!unhook) std::cerr << "    " << unhook.error().toString() << std::endl;

        uint8_t after[16]{};
        CHECK(mm.Read(target, after, sizeof(after)), "read restored prologue");
        CHECK(std::memcmp(after, junk, sizeof(junk)) != 0, "prologue no longer INT3 junk");

        // Idempotent clean path
        CHECK(mm.UnhookNtdll(), "second UnhookNtdll (already clean) succeeds");

        // Syscalls still work after refresh
        void* p = mm.Alloc(0x1000, qmem::Protection::ReadWrite);
        CHECK(p != nullptr, "Alloc works after UnhookNtdll");
        if (p) mm.Dealloc(p);

        if (g_failures != 0) {
            std::cerr << "[-] " << g_failures << " check(s) failed" << std::endl;
            return 1;
        }
        std::cout << "[***] UNHOOK TESTS PASSED [***]" << std::endl;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "[-] Exception: " << e.what() << std::endl;
        return 1;
    }
}
