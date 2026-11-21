#include <qmem/injector.hpp>
#include <iostream>
#include <fstream>
#include <vector>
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

static bool ReadFile(const std::string& path, std::vector<uint8_t>& out) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) return false;
    auto sz = f.tellg();
    if (sz <= 0) return false;
    f.seekg(0);
    out.resize(static_cast<size_t>(sz));
    return static_cast<bool>(f.read(reinterpret_cast<char*>(out.data()), sz));
}

int main(int argc, char** argv) {
    try {
        qmem::Logger::Instance().setConsoleEnabled(false);
        qmem::Logger::Instance().setLevel(qmem::LogLevel::Warn);

        std::cout << "[*] Reflective injection tests" << std::endl;
        qmem::MemoryManager mm(GetCurrentProcess());

        CHECK(!qmem::Injector::InjectReflectiveMemory(mm, GetCurrentProcess(), nullptr, 0),
              "rejects null buffer");
        CHECK(!qmem::Injector::InjectReflectiveMemory(mm, GetCurrentProcess(), "MZ", 2),
              "rejects truncated PE");

        std::string dllPath = "payload_dll.dll";
        if (argc > 1) dllPath = argv[1];

        std::vector<uint8_t> bytes;
        if (!ReadFile(dllPath, bytes)) {
            std::cerr << "[-] Could not read " << dllPath
                      << " (build payload_dll and pass path)" << std::endl;
            return 1;
        }
        CHECK(!bytes.empty(), "loaded payload_dll bytes");

        void* base = nullptr;
        qmem::MapOptions opts;
        opts.outBase = &base;
        opts.registerVeh = false; // keep test light

        CHECK(qmem::Injector::InjectReflectiveMemory(mm, GetCurrentProcess(),
                                                     bytes.data(), bytes.size(), opts),
              "InjectReflectiveMemory succeeds");
        CHECK(base != nullptr, "outBase set");

        // Image is mapped but must NOT appear in PEB LDR lists under its file name
        CHECK(mm.GetRemoteModule(L"payload_dll.dll") == nullptr,
              "payload_dll.dll absent from PEB after reflective map");

        // Headers erased + typically PAGE_NOACCESS — must not look like a mapped PE
        uint16_t mz = 0;
        const bool readable = mm.Read(base, &mz, sizeof(mz));
        CHECK(!readable || mz != IMAGE_DOS_SIGNATURE,
              "PE headers erased or inaccessible at base");

        // Path-based API (fresh process image of the same DLL)
        void* base2 = nullptr;
        qmem::MapOptions opts2;
        opts2.outBase = &base2;
        opts2.registerVeh = false;
        CHECK(qmem::Injector::InjectReflective(mm, GetCurrentProcess(), dllPath, opts2),
              "InjectReflective(path) succeeds");
        CHECK(base2 != nullptr, "path reflective outBase set");
        CHECK(base2 != base, "path reflective used a distinct base");

        if (g_failures != 0) {
            std::cerr << "[-] " << g_failures << " check(s) failed" << std::endl;
            return 1;
        }
        std::cout << "[***] REFLECTIVE TESTS PASSED [***]" << std::endl;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "[-] Exception: " << e.what() << std::endl;
        return 1;
    }
}
