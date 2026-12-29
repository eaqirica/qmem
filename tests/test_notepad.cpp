#include <qmem/qmem.hpp>
#include <iostream>
#include <windows.h>
#include <string>

namespace {
struct ProcessBasicInfoLocal {
    NTSTATUS ExitStatus;
    PVOID PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
};

// Fallback when the PEB module list is not ready yet (UWP notepad).
void* PebImageBase(qmem::MemoryManager& mm, HANDLE hProcess) {
    ProcessBasicInfoLocal pbi{};
    NTSTATUS st = mm.Syscall("NtQueryInformationProcess", hProcess,
                             reinterpret_cast<void*>(static_cast<uintptr_t>(0)),
                             &pbi, reinterpret_cast<void*>(static_cast<uintptr_t>(sizeof(pbi))),
                             nullptr);
    if (st != 0 || !pbi.PebBaseAddress) return nullptr;
    void* base = nullptr;
    if (!mm.Read(static_cast<uint8_t*>(pbi.PebBaseAddress) + 0x10, &base, sizeof(base)))
        return nullptr;
    return base;
}
} // namespace

int main() {
    try {
        std::cout << "[+] Starting notepad.exe..." << std::endl;
        STARTUPINFOA si = { sizeof(si) };
        PROCESS_INFORMATION pi = { 0 };
        
        // Use CreateProcessA with notepad.exe
        if (!CreateProcessA(NULL, (LPSTR)"notepad.exe", NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
            std::cerr << "[-] Failed to start notepad.exe. Error: " << GetLastError() << std::endl;
            return 1;
        }

        qmem::MemoryManager mm(pi.hProcess);
        std::cout << "[+] Notepad PID: " << pi.dwProcessId << std::endl;

        // 1. Find notepad module (UWP notepad starts lazily — poll instead of fixed sleep)
        void* notepadBase = nullptr;
        for (int attempt = 0; attempt < 50 && !notepadBase; ++attempt) {
            notepadBase = mm.GetRemoteModule(L"notepad.exe");
            if (!notepadBase) Sleep(100);
        }
        if (!notepadBase) notepadBase = PebImageBase(mm, pi.hProcess);
        if (!notepadBase) {
            std::cerr << "[-] Failed to find notepad.exe module." << std::endl;
            TerminateProcess(pi.hProcess, 1);
            return 1;
        }
        std::cout << "[+] Notepad base address: " << notepadBase << std::endl;

        // 2. Read PE header to verify
        IMAGE_DOS_HEADER dosHeader = { 0 };
        if (!mm.Read(notepadBase, &dosHeader, sizeof(dosHeader)) || dosHeader.e_magic != IMAGE_DOS_SIGNATURE) {
            std::cerr << "[-] Failed to read DOS header." << std::endl;
            TerminateProcess(pi.hProcess, 1);
            return 1;
        }
        std::cout << "[+] Successfully read DOS header!" << std::endl;

        // 3. Read NT header
        IMAGE_NT_HEADERS64 ntHeaders = { 0 };
        if (!mm.Read(reinterpret_cast<uint8_t*>(notepadBase) + dosHeader.e_lfanew, &ntHeaders, sizeof(ntHeaders))) {
             std::cerr << "[-] Failed to read NT header." << std::endl;
             TerminateProcess(pi.hProcess, 1);
             return 1;
        }
        std::cout << "[+] Successfully read NT header! Machine: " << ntHeaders.FileHeader.Machine << std::endl;

        // Cleanup
        TerminateProcess(pi.hProcess, 0); // Close notepad
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);

        std::cout << "[***] NOTEPAD TEST PASSED [***]" << std::endl;

    } catch (const std::exception& e) {
        std::cerr << "[-] Exception: " << e.what() << std::endl;
        return 1;
    }

    return 0;
}
