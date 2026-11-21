#pragma once

#include <windows.h>
#include <tlhelp32.h>
#include <cstdint>
#include <string>
#include <vector>
#include "qmem.hpp"

namespace qmem {

// Lifetime of a remote exec stub (hijack / APC). WaitAndFreeStub polls doneFlag then frees.
struct RemoteStub {
    void*  code = nullptr;
    void*  doneFlag = nullptr; // ULONG_PTR in target; set to 1 when stub finishes
    size_t codeSize = 0;

    explicit operator bool() const { return code != nullptr; }
};

struct MapOptions {
    bool eraseHeaders = false;       // zero PE headers after DllMain
    bool initSecurityCookie = true;  // seed IMAGE_LOAD_CONFIG SecurityCookie
    bool registerVeh = true;         // VEH in addition / fallback to RtlAddFunctionTable
    void** outBase = nullptr;        // optional: remote image base
    void** outEntry = nullptr;       // optional: AddressOfEntryPoint (or null if none)
};

// Result of ProcessHollow / ProcessDoppelgang. Caller owns hProcess / hThread.
struct SpawnedProcess {
    HANDLE hProcess = nullptr;
    HANDLE hThread = nullptr;
    DWORD  pid = 0;
    void*  imageBase = nullptr;
    void*  entryPoint = nullptr;
};

class Injector {
public:
    static bool InjectLoadLibrary(MemoryManager& mm, HANDLE hProcess, const std::string& dllPath);

    static bool InjectManualMap(MemoryManager& mm, HANDLE hProcess, const std::string& dllPath,
                                const MapOptions& opts = {});

    // Create hostExe suspended, unmap original image, map payload via SEC_IMAGE, resume Ldr.
    static bool ProcessHollow(const std::wstring& hostExe, const std::string& payloadExe,
                              SpawnedProcess& out, bool resume = true);

    // Doppelgänging: TxF SEC_IMAGE into suspended coverExe when transactions work;
    // otherwise ghostly hollowing (temp PE + SEC_IMAGE + ProcessHollow).
    static bool ProcessDoppelgang(const std::wstring& coverExe, const std::string& payloadExe,
                                  SpawnedProcess& out, bool resume = true);

    // Suspend a remote thread, call remoteFn(a1,a2,a3), restore RIP.
    // If outStub != nullptr, fills RemoteStub (caller must WaitAndFreeStub).
    // If outStub == nullptr, waits up to stubWaitMs then frees automatically.
    static bool InjectThreadHijack(MemoryManager& mm, HANDLE hProcess, void* remoteFn,
                                   ULONG_PTR a1 = 0, ULONG_PTR a2 = 0, ULONG_PTR a3 = 0,
                                   HANDLE hTargetThread = nullptr,
                                   RemoteStub* outStub = nullptr,
                                   DWORD stubWaitMs = 5000);

    // Queue APC invoking remoteFn(a1,a2,a3). Same stub lifetime rules as hijack.
    static bool InjectAPC(MemoryManager& mm, HANDLE hProcess, void* remoteFn,
                          ULONG_PTR a1 = 0, ULONG_PTR a2 = 0, ULONG_PTR a3 = 0,
                          HANDLE hTargetThread = nullptr,
                          RemoteStub* outStub = nullptr,
                          DWORD stubWaitMs = 5000);

    static bool InjectModuleStomp(MemoryManager& mm, HANDLE hProcess,
                                  const std::string& targetModuleName, const std::string& dllPath,
                                  const MapOptions& opts = {});

    // Poll doneFlag; on success free code + flag. Returns false on timeout (stub left allocated).
    static bool WaitAndFreeStub(MemoryManager& mm, RemoteStub& stub, DWORD timeoutMs = 5000);

private:
    struct PEHeader {
        PIMAGE_DOS_HEADER dos_header;
        PIMAGE_NT_HEADERS64 nt_headers;
    };

    static PEHeader ParsePE(const std::vector<uint8_t>& buffer);
    static void MapSections(std::vector<uint8_t>& localImage, const std::vector<uint8_t>& file, PIMAGE_NT_HEADERS64 nt);
    static bool ApplyRelocations(std::vector<uint8_t>& localImage, PIMAGE_NT_HEADERS64 nt, uintptr_t delta);
    static bool ResolveImportsRemote(MemoryManager& mm, std::vector<uint8_t>& localImage, PIMAGE_NT_HEADERS64 nt);
    static bool ResolveDelayImportsRemote(MemoryManager& mm, std::vector<uint8_t>& localImage, PIMAGE_NT_HEADERS64 nt);
    static bool ResolveThunkTable(MemoryManager& mm, void* moduleBase, std::vector<uint8_t>& localImage,
                                  DWORD namesRva, DWORD iatRva);
    static void* ResolveRemoteProc(MemoryManager& mm, void* moduleBase, PIMAGE_THUNK_DATA64 thunk,
                                   const uint8_t* localImage, size_t imageSize);
    static Protection SectionProtection(DWORD characteristics);
    static bool RunTlsCallbacks(MemoryManager& mm, void* remoteBase, const std::vector<uint8_t>& localImage, PIMAGE_NT_HEADERS64 nt);
    static bool RegisterExceptionTable(MemoryManager& mm, void* remoteBase, PIMAGE_NT_HEADERS64 nt);
    static bool RegisterVehFallback(MemoryManager& mm, void* remoteBase, size_t imageSize);
    static bool InitSecurityCookie(std::vector<uint8_t>& localImage, PIMAGE_NT_HEADERS64 nt, void* remoteBase);
    static bool EraseHeaders(MemoryManager& mm, void* remoteBase, PIMAGE_NT_HEADERS64 nt);
    static bool CallDllMain(MemoryManager& mm, void* remoteBase, void* entryPoint);

    static bool RvaInImage(size_t rva, size_t size, size_t imageSize);
    static bool DirInImage(const IMAGE_DATA_DIRECTORY& dir, size_t imageSize);

    // importMode: 0 = remote LdrLoadDll, 1 = local ASLR GetProcAddress, 2 = skip (loader fills IAT)
    static bool PrepareImage(MemoryManager& mm, const std::string& dllPath, void* forcedBase,
                             std::vector<uint8_t>& localImage, PIMAGE_NT_HEADERS64& localNt,
                             void*& remoteBase, bool& allocatedRemote,
                             int importMode = 0);

    static bool ActivateImage(MemoryManager& mm, void* remoteBase,
                              std::vector<uint8_t>& localImage, PIMAGE_NT_HEADERS64 localNt,
                              const MapOptions& opts);

    static HANDLE FindTargetThread(HANDLE hProcess);
    static DWORD ProcessIdOf(HANDLE hProcess);

    static bool FinishStub(MemoryManager& mm, RemoteStub& stub, RemoteStub* outStub, DWORD stubWaitMs);

    static bool ReadFileBytes(const std::string& path, std::vector<uint8_t>& out);
    static bool WriteMappedExe(MemoryManager& mm, void* remoteBase,
                               std::vector<uint8_t>& localImage, PIMAGE_NT_HEADERS64 localNt);
    static bool UpdatePebImageBase(MemoryManager& mm, void* peb, void* newBase);
    static bool SetupProcessParameters(MemoryManager& mm, void* peb, const std::wstring& imagePath);
    static HANDLE CreateTransactedSection(const std::vector<uint8_t>& payload);
};

} // namespace qmem
