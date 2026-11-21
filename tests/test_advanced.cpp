#include <qmem/injector.hpp>
#include <atomic>
#include <chrono>
#include <iostream>
#include <windows.h>

namespace {

std::atomic<int> g_marker{0};
std::atomic<bool> g_worker_run{true};

void MarkerFn(ULONG_PTR a1, ULONG_PTR /*a2*/, ULONG_PTR /*a3*/) {
    g_marker.store(static_cast<int>(a1), std::memory_order_release);
}

DWORD WINAPI WorkerThread(LPVOID) {
    while (g_worker_run.load(std::memory_order_acquire)) {
        SleepEx(50, TRUE);
    }
    return 0;
}

bool WaitForMarker(int expected, int timeoutMs = 5000) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    while (std::chrono::steady_clock::now() < deadline) {
        if (g_marker.load(std::memory_order_acquire) == expected) return true;
        Sleep(10);
    }
    return g_marker.load(std::memory_order_acquire) == expected;
}

void StopWorker(HANDLE hWorker) {
    g_worker_run = false;
    WaitForSingleObject(hWorker, 2000);
    CloseHandle(hWorker);
}

} // namespace

int main() {
    try {
        HANDLE hWorker = CreateThread(nullptr, 0, WorkerThread, nullptr, 0, nullptr);
        if (!hWorker) {
            std::cerr << "[-] Failed to create worker thread" << std::endl;
            return 1;
        }
        Sleep(100);

        qmem::MemoryManager mm(GetCurrentProcess());
        auto* fn = reinterpret_cast<void*>(&MarkerFn);

        g_marker.store(0, std::memory_order_release);
        ULONG_PTR ignored = 0;
        if (!mm.RemoteCall(fn, &ignored, 0xAAAA, 0, 0) || !WaitForMarker(0xAAAA, 2000)) {
            std::cerr << "[-] RemoteCall sanity failed (got " << g_marker.load() << ")" << std::endl;
            StopWorker(hWorker);
            return 1;
        }
        std::cout << "[+] RemoteCall sanity OK" << std::endl;

        // Hijack with explicit stub hand-off + WaitAndFreeStub
        g_marker.store(0, std::memory_order_release);
        qmem::RemoteStub hijackStub{};
        if (!qmem::Injector::InjectThreadHijack(mm, GetCurrentProcess(), fn, 0x1111, 0, 0,
                                                hWorker, &hijackStub, 0)) {
            std::cerr << "[-] InjectThreadHijack failed" << std::endl;
            StopWorker(hWorker);
            return 1;
        }
        if (!WaitForMarker(0x1111)) {
            std::cerr << "[-] Thread hijack marker not set (got " << g_marker.load() << ")" << std::endl;
            StopWorker(hWorker);
            return 1;
        }
        if (!qmem::Injector::WaitAndFreeStub(mm, hijackStub, 2000)) {
            std::cerr << "[-] WaitAndFreeStub(hijack) failed" << std::endl;
            StopWorker(hWorker);
            return 1;
        }
        std::cout << "[+] Thread hijack + stub free OK" << std::endl;

        // APC with auto wait/free
        g_marker.store(0, std::memory_order_release);
        if (!qmem::Injector::InjectAPC(mm, GetCurrentProcess(), fn, 0x2222, 0, 0, hWorker)) {
            std::cerr << "[-] InjectAPC failed" << std::endl;
            StopWorker(hWorker);
            return 1;
        }
        if (!WaitForMarker(0x2222)) {
            std::cerr << "[-] APC marker not set (got " << g_marker.load() << ")" << std::endl;
            StopWorker(hWorker);
            return 1;
        }
        std::cout << "[+] APC injection + auto stub free OK" << std::endl;

        if (qmem::Injector::InjectModuleStomp(mm, GetCurrentProcess(), "user32.dll",
                                              "C:\\nonexistent_qmem_payload.dll")) {
            std::cerr << "[-] Module stomp should have failed for missing DLL" << std::endl;
            StopWorker(hWorker);
            return 1;
        }
        std::cout << "[+] Module stomp rejects missing payload" << std::endl;

        // FindPatternInModule
        uintptr_t mz = mm.FindPatternInModule(L"ntdll.dll", "4D 5A");
        if (!mz) {
            std::cerr << "[-] FindPatternInModule(ntdll MZ) failed" << std::endl;
            StopWorker(hWorker);
            return 1;
        }
        if (mz != reinterpret_cast<uintptr_t>(mm.GetRemoteModule(L"ntdll.dll"))) {
            std::cerr << "[-] FindPatternInModule address mismatch" << std::endl;
            StopWorker(hWorker);
            return 1;
        }
        std::cout << "[+] FindPatternInModule OK" << std::endl;

        StopWorker(hWorker);
        std::cout << "[***] ADVANCED INJECTION TESTS PASSED [***]" << std::endl;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "[-] Exception: " << e.what() << std::endl;
        return 1;
    }
}
