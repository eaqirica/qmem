#include <qmem/injector.hpp>
#include <iostream>
#include <string>
#include <windows.h>

int main() {
    try {
        qmem::MemoryManager mm;

        void* k32 = mm.GetRemoteModule(L"kernel32.dll");
        if (!k32 || k32 != GetModuleHandleW(L"kernel32.dll")) {
            std::cerr << "[-] GetRemoteModule(kernel32) failed" << std::endl;
            return 1;
        }

        void* pTick = mm.GetRemoteExport(k32, "GetTickCount");
        if (!pTick) {
            std::cerr << "[-] GetRemoteExport(GetTickCount) failed" << std::endl;
            return 1;
        }

        ULONG_PTR ticks = 0;
        if (!mm.RemoteCall(pTick, &ticks) || ticks == 0) {
            std::cerr << "[-] RemoteCall(GetTickCount) failed" << std::endl;
            return 1;
        }

        // LdrLoadDll path (already-loaded module must still resolve)
        void* user32 = mm.LoadRemoteModule(L"user32.dll");
        if (!user32 || user32 != GetModuleHandleW(L"user32.dll")) {
            std::cerr << "[-] LoadRemoteModule(user32) failed" << std::endl;
            return 1;
        }

        char sysDir[MAX_PATH]{};
        GetSystemDirectoryA(sysDir, MAX_PATH);
        std::string user32Path = std::string(sysDir) + "\\user32.dll";
        if (!qmem::Injector::InjectLoadLibrary(mm, mm.Process(), user32Path)) {
            std::cerr << "[-] InjectLoadLibrary(user32) failed" << std::endl;
            return 1;
        }

        std::cout << "[+] RemoteCall ticks=" << ticks << std::endl;
        std::cout << "[***] INJECTION / REMOTE API TESTS PASSED [***]" << std::endl;
    } catch (const std::exception& e) {
        std::cerr << "[-] Exception: " << e.what() << std::endl;
        return 1;
    }
    return 0;
}
