#include <qmem/qmem.hpp>
#include <iostream>
#include <windows.h>
#include <string>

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

        // Wait a bit for notepad to initialize
        Sleep(1000);

        qmem::MemoryManager mm(pi.hProcess);
        std::cout << "[+] Notepad PID: " << pi.dwProcessId << std::endl;

        // 1. Find notepad module
        void* notepadBase = mm.GetRemoteModule(L"notepad.exe");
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
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        TerminateProcess(pi.hProcess, 0); // Close notepad

        std::cout << "[***] NOTEPAD TEST PASSED [***]" << std::endl;

    } catch (const std::exception& e) {
        std::cerr << "[-] Exception: " << e.what() << std::endl;
        return 1;
    }

    return 0;
}
