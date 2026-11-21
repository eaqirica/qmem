#pragma once

#include <windows.h>
#include <string>
#include <vector>
#include "qmem.hpp"

namespace qmem {

class Injector {
public:
    // LdrLoadDll in the target (path / module name resolved in target)
    static bool InjectLoadLibrary(MemoryManager& mm, HANDLE hProcess, const std::string& dllPath);

    // Full manual map: sections, relocs, remote imports, delay-load,
    // TLS callbacks, RtlAddFunctionTable, DllMain
    static bool InjectManualMap(MemoryManager& mm, HANDLE hProcess, const std::string& dllPath);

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
};

} // namespace qmem
