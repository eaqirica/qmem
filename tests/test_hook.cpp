#include <qmem/qmem.hpp>
#include <iostream>
#include <windows.h>

static int g_orig_calls = 0;
static int g_hook_calls = 0;
static int (*g_tramp)(int) = nullptr;

// Enough instructions for a 14-byte steal; volatile + noinline keep a real body.
#pragma optimize("", off)
__declspec(noinline) static int TargetFn(int x) {
    volatile int a = x;
    a += 1;
    a += 2;
    a += 3;
    a += 4;
    g_orig_calls++;
    return a - 9; // == x + 1
}

__declspec(noinline) static int HookFn(int x) {
    g_hook_calls++;
    if (g_tramp) return g_tramp(x) + 100;
    return x;
}
#pragma optimize("", on)

int main() {
    try {
        qmem::MemoryManager mm;

        std::vector<uint8_t> original;
        void* tramp = nullptr;

        if (!mm.Hook(reinterpret_cast<void*>(&TargetFn), reinterpret_cast<void*>(&HookFn), 0,
                     original, &tramp)) {
            std::cerr << "[-] Hook(auto) failed" << std::endl;
            return 1;
        }

        g_tramp = reinterpret_cast<int (*)(int)>(tramp);

        g_orig_calls = 0;
        g_hook_calls = 0;
        int r = TargetFn(5);
        if (g_hook_calls != 1) {
            std::cerr << "[-] Hook not invoked (calls=" << g_hook_calls << ")" << std::endl;
            return 1;
        }
        if (r != 106) {
            std::cerr << "[-] Unexpected hooked result: " << r << std::endl;
            return 1;
        }
        std::cout << "[+] Hook + trampoline OK (stolen=" << original.size() << ")" << std::endl;

        if (!mm.Unhook(reinterpret_cast<void*>(&TargetFn), original, tramp)) {
            std::cerr << "[-] Unhook failed" << std::endl;
            return 1;
        }
        g_tramp = nullptr;

        g_orig_calls = 0;
        g_hook_calls = 0;
        r = TargetFn(5);
        if (g_hook_calls != 0 || r != 6) {
            std::cerr << "[-] After unhook: hook_calls=" << g_hook_calls << " r=" << r << std::endl;
            return 1;
        }
        std::cout << "[+] Unhook OK" << std::endl;

        std::cout << "[***] HOOK TESTS PASSED [***]" << std::endl;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "[-] Exception: " << e.what() << std::endl;
        return 1;
    }
}
