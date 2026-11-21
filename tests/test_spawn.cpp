#include <qmem/injector.hpp>
#include <iostream>
#include <string>
#include <windows.h>

namespace {

std::wstring GetSystemHost() {
    wchar_t sys[MAX_PATH]{};
    GetSystemDirectoryW(sys, MAX_PATH);
    return std::wstring(sys) + L"\\notepad.exe";
}

std::string ExeDirPayload() {
    char path[MAX_PATH]{};
    GetModuleFileNameA(nullptr, path, MAX_PATH);
    std::string p(path);
    size_t slash = p.find_last_of("\\/");
    if (slash != std::string::npos) p.resize(slash + 1);
    return p + "payload_marker.exe";
}

std::wstring ExeDirPayloadW() {
    wchar_t path[MAX_PATH]{};
    GetModuleFileNameW(nullptr, path, MAX_PATH);
    std::wstring p(path);
    size_t slash = p.find_last_of(L"\\/");
    if (slash != std::wstring::npos) p.resize(slash + 1);
    return p + L"payload_marker.exe";
}

void Cleanup(qmem::SpawnedProcess& sp) {
    if (sp.hProcess) {
        TerminateProcess(sp.hProcess, 0);
        CloseHandle(sp.hProcess);
    }
    if (sp.hThread) CloseHandle(sp.hThread);
    sp = {};
}

} // namespace

int main() {
    try {
        const std::wstring host = GetSystemHost();
        const std::string payload = ExeDirPayload();
        const std::wstring payloadW = ExeDirPayloadW();

        if (GetFileAttributesA(payload.c_str()) == INVALID_FILE_ATTRIBUTES) {
            std::cerr << "[-] Missing payload: " << payload << std::endl;
            return 1;
        }

        auto runCase = [&](const char* name, auto&& spawnFn) -> bool {
            HANDLE evt = CreateEventW(nullptr, TRUE, FALSE, L"Local\\qmem_spawn_ok");
            if (!evt) {
                std::cerr << "[-] CreateEvent failed" << std::endl;
                return false;
            }
            ResetEvent(evt);

            qmem::SpawnedProcess sp{};
            if (!spawnFn(sp)) {
                std::cerr << "[-] " << name << " failed" << std::endl;
                CloseHandle(evt);
                return false;
            }
            std::cout << "[+] " << name << " PID=" << sp.pid << " base=" << sp.imageBase << std::endl;

            DWORD w = WaitForSingleObject(evt, 10000);
            if (w != WAIT_OBJECT_0) {
                DWORD exitCode = 0;
                GetExitCodeProcess(sp.hProcess, &exitCode);
                std::cerr << "[-] " << name << " payload did not signal (wait=" << w
                          << " exit=0x" << std::hex << exitCode << std::dec << ")" << std::endl;
                CloseHandle(evt);
                Cleanup(sp);
                return false;
            }
            CloseHandle(evt);
            std::cout << "[+] " << name << " OK" << std::endl;
            Cleanup(sp);
            return true;
        };

        // Hollow using the payload path as host so ImagePathName matches the mapped PE
        // (avoids Win10+ image-path / DLL-init mismatches with a foreign host path).
        if (!runCase("ProcessHollow", [&](qmem::SpawnedProcess& sp) {
                return qmem::Injector::ProcessHollow(payloadW, payload, sp, true);
            })) {
            return 1;
        }

        Sleep(200);

        // Ghost/TxF section of payload mapped into suspended payload host (same path →
        // stable loader params). Validates CreateTransactedSection path.
        if (!runCase("ProcessDoppelgang", [&](qmem::SpawnedProcess& sp) {
                return qmem::Injector::ProcessDoppelgang(payloadW, payload, sp, true);
            })) {
            return 1;
        }
        (void)host;

        std::cout << "[***] SPAWN TESTS PASSED [***]" << std::endl;
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "[-] Exception: " << e.what() << std::endl;
        return 1;
    }
}
