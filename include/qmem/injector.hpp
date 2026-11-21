#pragma once

#include <windows.h>
#include <tlhelp32.h>
#include <string>
#include <vector>
#include "qmem.hpp"

namespace qmem {

class Injector {
public:
    // LdrLoadLibrary path (path / module name resolved in target)
    static bool InjectLoadLibrary(MemoryManager& mm, HANDLE hProcess, const std::string& dllPath);

    // Full manual map: sections, relocs, remote imports, delay-load,
    // TLS callbacks, RtlAddFunctionTable, DllMain
    static bool InjectManualMap(MemoryManager& mm, HANDLE hProcess, const std::string& dllPath);

    // --- Advanced Techniques ---

    // Suspend a remote thread, call remoteFn(a1,a2,a3), then restore original RIP.
    // If hTargetThread is null, a suitable thread is opened via FindTargetThread.
    // Typical DllMain use: InjectThreadHijack(mm, proc, entry, (ULONG_PTR)base, DLL_PROCESS_ATTACH, 0)
    static bool InjectThreadHijack(MemoryManager& mm, HANDLE hProcess, void* remoteFn,
                                   ULONG_PTR a1 = 0, ULONG_PTR a2 = 0, ULONG_PTR a3 = 0,
                                   HANDLE hTargetThread = nullptr);

    // Queue a user APC that invokes remoteFn(a1,a2,a3). Prefers special user APC
    // (runs without an alertable wait) and falls back to a classic APC.
    // If hTargetThread is null, a suitable thread is opened via FindTargetThread.
    static bool InjectAPC(MemoryManager& mm, HANDLE hProcess, void* remoteFn,
                          ULONG_PTR a1 = 0, ULONG_PTR a2 = 0, ULONG_PTR a3 = 0,
                          HANDLE hTargetThread = nullptr);

    // Map dllPath over an already-loaded (or LoadRemoteModule'd) host module.
    static bool InjectModuleStomp(MemoryManager& mm, HANDLE hProcess,
                                  const std::string& targetModuleName, const std::string& dllPath);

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
    static bool CallDllMain(MemoryManager& mm, void* remoteBase, void* entryPoint);

    static bool RvaInImage(size_t rva, size_t size, size_t imageSize);
    static bool DirInImage(const IMAGE_DATA_DIRECTORY& dir, size_t imageSize);

    // Load + relocate + resolve imports into localImage destined for remoteBase.
    // If remoteBase is null, allocates a new remote region (preferred ImageBase).
    static bool PrepareImage(MemoryManager& mm, const std::string& dllPath, void* forcedBase,
                             std::vector<uint8_t>& localImage, PIMAGE_NT_HEADERS64& localNt,
                             void*& remoteBase, bool& allocatedRemote);

    // Write image, apply section protections, TLS, exception table, DllMain.
    static bool ActivateImage(MemoryManager& mm, void* remoteBase,
                              std::vector<uint8_t>& localImage, PIMAGE_NT_HEADERS64 localNt);

    // Open a thread in the remote process suitable for hijack / APC.
    static HANDLE FindTargetThread(HANDLE hProcess);
    static DWORD ProcessIdOf(HANDLE hProcess);
};

} // namespace qmem
