#include <qmem/qmem.hpp>
#include <iostream>
#include <windows.h>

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
        qmem::Logger::Instance().setLevel(qmem::LogLevel::Warn);
        qmem::Logger::Instance().setConsoleEnabled(false);

        std::cout << "[*] HideModule / PEB unlink tests" << std::endl;

        qmem::MemoryManager mm;

        // Load a non-critical DLL we can safely unlink from PEB lists
        HMODULE hMod = LoadLibraryW(L"winhttp.dll");
        CHECK(hMod != nullptr, "LoadLibraryW(winhttp.dll)");
        if (!hMod) return 1;

        CHECK(mm.GetRemoteModule(L"winhttp.dll") != nullptr,
              "GetRemoteModule finds winhttp before hide");

        auto hide = mm.HideModuleEx(L"winhttp.dll");
        CHECK(hide.ok(), "HideModuleEx(winhttp.dll) succeeds");
        if (!hide) {
            std::cerr << "    " << hide.error().toString() << std::endl;
        }

        CHECK(mm.GetRemoteModule(L"winhttp.dll") == nullptr,
              "GetRemoteModule no longer finds winhttp (PEB hidden)");

        CHECK(GetModuleHandleW(L"winhttp.dll") != nullptr,
              "GetModuleHandle still sees mapped winhttp");

        // Idempotent second hide should fail with not-found (already unlinked)
        auto again = mm.HideModuleEx(L"winhttp.dll");
        CHECK(again.isError(), "second HideModuleEx reports not found");
        CHECK(again.error().message.find("not found") != std::string::npos,
              "second hide error mentions not found");

        // Safety: refuse ntdll
        auto ntdll = mm.HideModuleEx(L"ntdll.dll");
        CHECK(ntdll.isError(), "HideModuleEx refuses ntdll.dll");
        CHECK(ntdll.error().message.find("ntdll") != std::string::npos,
              "ntdll refusal message");
        CHECK(mm.GetRemoteModule(L"ntdll.dll") != nullptr,
              "ntdll still visible in PEB");

        // Safety: refuse empty / null
        CHECK(mm.HideModuleEx(L"").isError(), "HideModuleEx rejects empty name");
        CHECK(!mm.HideModule(nullptr), "HideModule(nullptr) returns false");

        // Legacy bool API
        HMODULE h2 = LoadLibraryW(L"wininet.dll");
        CHECK(h2 != nullptr, "LoadLibraryW(wininet.dll)");
        if (h2) {
            CHECK(mm.HideModule(L"wininet.dll"), "HideModule bool API succeeds");
            CHECK(mm.GetRemoteModule(L"wininet.dll") == nullptr,
                  "wininet hidden from GetRemoteModule");
        }

        if (g_failures != 0) {
            std::cerr << "[-] " << g_failures << " check(s) failed" << std::endl;
            return 1;
        }
        std::cout << "[***] HIDE MODULE TESTS PASSED [***]" << std::endl;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "[-] Exception: " << e.what() << std::endl;
        return 1;
    }
}
