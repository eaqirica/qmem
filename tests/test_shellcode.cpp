#include <qmem/injector.hpp>
#include <iostream>
#include <cstring>
#include <thread>
#include <atomic>
#include <chrono>

static int g_failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        std::cerr << "[-] FAIL: " << (msg) << std::endl; \
        ++g_failures; \
    } else { \
        std::cout << "[+] " << (msg) << std::endl; \
    } \
} while (0)

static void TestExecuteShellcode() {
    qmem::MemoryManager mm;

    // mov eax, 0x1337; ret  — thread exit code
    const uint8_t sc[] = { 0xB8, 0x37, 0x13, 0x00, 0x00, 0xC3 };

    qmem::ShellcodeOptions opts;
    opts.wait = true;
    opts.cleanup = true;
    opts.waitMs = 5000;

    auto r = qmem::Injector::ExecuteShellcodeEx(mm, sc, sizeof(sc), opts);
    CHECK(r.ok(), "ExecuteShellcodeEx succeeds");
    if (r) {
        CHECK(r.value() == 0x1337, "shellcode exit status is 0x1337");
    }

    CHECK(!qmem::Injector::ExecuteShellcode(mm, nullptr, 0), "empty shellcode rejected");
}

static void TestSpoofStack() {
    qmem::MemoryManager mm;
    std::atomic<bool> run{true};

    std::thread worker([&run]() {
        while (run.load()) {
            Sleep(10);
        }
    });

    HANDLE hThread = static_cast<HANDLE>(worker.native_handle());
    CHECK(hThread != nullptr, "worker native_handle");

    ULONG prev = 0;
    CHECK(mm.Syscall("NtSuspendThread", hThread, &prev) == 0, "suspend worker");

    alignas(16) CONTEXT ctx{};
    ctx.ContextFlags = CONTEXT_FULL;
    CHECK(mm.Syscall("NtGetContextThread", hThread, &ctx) == 0, "get worker context");

    const uint64_t oldRsp = ctx.Rsp;
    auto spoof = qmem::Injector::SpoofStackEx(mm, ctx, L"kernel32.dll", 2);
    CHECK(spoof.ok(), "SpoofStackEx succeeds");
    if (!spoof) std::cerr << "    " << spoof.error().toString() << std::endl;

    CHECK(ctx.Rsp < oldRsp, "Rsp lowered after spoof");
    CHECK((ctx.Rsp & 0xF) == 0, "Rsp 16-byte aligned");

    uint64_t frame0 = 0, frame1 = 0;
    CHECK(mm.Read(reinterpret_cast<void*>(ctx.Rsp), &frame0, sizeof(frame0)), "read fake frame 0");
    CHECK(mm.Read(reinterpret_cast<void*>(ctx.Rsp + 8), &frame1, sizeof(frame1)), "read fake frame 1");

    void* k32 = mm.GetRemoteModule(L"kernel32.dll");
    CHECK(k32 != nullptr, "kernel32 base");
    IMAGE_NT_HEADERS64 nt{};
    IMAGE_DOS_HEADER dos{};
    mm.Read(k32, &dos, sizeof(dos));
    mm.Read(static_cast<uint8_t*>(k32) + dos.e_lfanew, &nt, sizeof(nt));
    const uint64_t k32End = reinterpret_cast<uint64_t>(k32) + nt.OptionalHeader.SizeOfImage;

    CHECK(frame0 >= reinterpret_cast<uint64_t>(k32) && frame0 < k32End,
          "fake frame 0 inside kernel32");
    CHECK(frame1 >= reinterpret_cast<uint64_t>(k32) && frame1 < k32End,
          "fake frame 1 inside kernel32");

    // Restore original stack pointer before resume (don't leave spoofed stack for join)
    ctx.ContextFlags = CONTEXT_CONTROL;
    ctx.Rsp = oldRsp;
    mm.Syscall("NtSetContextThread", hThread, &ctx);
    mm.Syscall("NtResumeThread", hThread, &prev);

    run.store(false);
    worker.join();
}

int main() {
    try {
        qmem::Logger::Instance().setConsoleEnabled(false);
        qmem::Logger::Instance().setLevel(qmem::LogLevel::Warn);

        std::cout << "[*] Shellcode / SpoofStack tests" << std::endl;
        TestExecuteShellcode();
        TestSpoofStack();

        if (g_failures != 0) {
            std::cerr << "[-] " << g_failures << " check(s) failed" << std::endl;
            return 1;
        }
        std::cout << "[***] SHELLCODE / SPOOF TESTS PASSED [***]" << std::endl;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "[-] Exception: " << e.what() << std::endl;
        return 1;
    }
}
