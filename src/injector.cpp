#include <qmem/injector.hpp>
#include <iostream>
#include <fstream>
#include <stdexcept>
#include <cstring>
#include <algorithm>
#include <cwctype>

namespace qmem {

namespace {

constexpr size_t kMaxTlsCallbacks = 64;
constexpr size_t kMaxImportDescriptors = 512;
constexpr size_t kMaxThunksPerModule = 8192;

std::wstring AnsiToWide(const char* s) {
    if (!s || !*s) return {};
    int n = MultiByteToWideChar(CP_ACP, 0, s, -1, nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n - 1), L'\0');
    if (n > 1) MultiByteToWideChar(CP_ACP, 0, s, -1, out.data(), n);
    return out;
}

std::wstring NormalizeModuleName(const char* ansiName) {
    std::wstring w = AnsiToWide(ansiName);
    for (auto& c : w) c = static_cast<wchar_t>(towlower(c));
    if (w.size() < 4 || w.compare(w.size() - 4, 4, L".dll") != 0) {
        w += L".dll";
    }
    return w;
}

bool ReadCString(const uint8_t* image, size_t imageSize, size_t rva, std::string& out, size_t maxLen = 260) {
    if (rva >= imageSize) return false;
    size_t maxAvail = (std::min)(maxLen, imageSize - rva);
    size_t len = 0;
    while (len < maxAvail && image[rva + len] != 0) ++len;
    if (len == maxAvail && (rva + len >= imageSize || image[rva + len] != 0)) {
        // No NUL within bounds
        if (len == maxLen) {
            out.assign(reinterpret_cast<const char*>(image + rva), len);
            return true;
        }
        return false;
    }
    out.assign(reinterpret_cast<const char*>(image + rva), len);
    return true;
}

} // namespace

bool Injector::RvaInImage(size_t rva, size_t size, size_t imageSize) {
    if (size == 0) return rva <= imageSize;
    return rva <= imageSize && size <= imageSize - rva;
}

bool Injector::DirInImage(const IMAGE_DATA_DIRECTORY& dir, size_t imageSize) {
    if (!dir.VirtualAddress || !dir.Size) return true;
    return RvaInImage(dir.VirtualAddress, dir.Size, imageSize);
}

bool Injector::InjectLoadLibrary(MemoryManager& mm, HANDLE /*hProcess*/, const std::string& dllPath) {
    std::wstring wide = AnsiToWide(dllPath.c_str());
    if (wide.empty()) return false;
    return mm.LoadRemoteModule(wide.c_str()) != nullptr;
}

Injector::PEHeader Injector::ParsePE(const std::vector<uint8_t>& buffer) {
    if (buffer.size() < sizeof(IMAGE_DOS_HEADER)) {
        throw std::runtime_error("File too small for DOS header");
    }

    PEHeader header{};
    header.dos_header = reinterpret_cast<PIMAGE_DOS_HEADER>(const_cast<uint8_t*>(buffer.data()));
    if (header.dos_header->e_magic != IMAGE_DOS_SIGNATURE) {
        throw std::runtime_error("Invalid DOS signature");
    }

    LONG lfanew = header.dos_header->e_lfanew;
    if (lfanew < 0 || static_cast<size_t>(lfanew) > buffer.size() ||
        buffer.size() - static_cast<size_t>(lfanew) < sizeof(IMAGE_NT_HEADERS64)) {
        throw std::runtime_error("Invalid e_lfanew");
    }

    header.nt_headers = reinterpret_cast<PIMAGE_NT_HEADERS64>(
        const_cast<uint8_t*>(buffer.data() + static_cast<size_t>(lfanew)));
    if (header.nt_headers->Signature != IMAGE_NT_SIGNATURE) {
        throw std::runtime_error("Invalid NT signature");
    }

    if (header.nt_headers->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) {
        throw std::runtime_error("Expected x64 PE image");
    }

    if (header.nt_headers->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        throw std::runtime_error("Expected PE32+ optional header");
    }

    // Ensure section table fits in the file buffer
    size_t sectionsOff = static_cast<size_t>(lfanew) + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
                         header.nt_headers->FileHeader.SizeOfOptionalHeader;
    size_t sectionsSize = static_cast<size_t>(header.nt_headers->FileHeader.NumberOfSections) *
                          sizeof(IMAGE_SECTION_HEADER);
    if (sectionsOff > buffer.size() || sectionsSize > buffer.size() - sectionsOff) {
        throw std::runtime_error("Section table out of bounds");
    }

    return header;
}

void Injector::MapSections(std::vector<uint8_t>& localImage, const std::vector<uint8_t>& file, PIMAGE_NT_HEADERS64 nt) {
    size_t headerSize = (std::min)(static_cast<size_t>(nt->OptionalHeader.SizeOfHeaders), file.size());
    std::memcpy(localImage.data(), file.data(), headerSize);

    PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (section[i].SizeOfRawData == 0) continue;

        size_t destOffset = section[i].VirtualAddress;
        size_t srcOffset = section[i].PointerToRawData;
        size_t copySize = section[i].SizeOfRawData;

        if (srcOffset > file.size() || copySize > file.size() - srcOffset) {
            throw std::runtime_error("Section raw data out of file bounds");
        }
        if (destOffset > localImage.size() || copySize > localImage.size() - destOffset) {
            throw std::runtime_error("Section exceeds SizeOfImage");
        }

        std::memcpy(localImage.data() + destOffset, file.data() + srcOffset, copySize);
    }
}

bool Injector::ApplyRelocations(std::vector<uint8_t>& localImage, PIMAGE_NT_HEADERS64 nt, uintptr_t delta) {
    if (delta == 0) return true;

    const auto& relocDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (relocDir.Size == 0 || relocDir.VirtualAddress == 0) return false;
    if (!DirInImage(relocDir, localImage.size())) return false;

    auto* reloc = reinterpret_cast<PIMAGE_BASE_RELOCATION>(localImage.data() + relocDir.VirtualAddress);
    auto* relocEnd = reinterpret_cast<PIMAGE_BASE_RELOCATION>(
        reinterpret_cast<uint8_t*>(reloc) + relocDir.Size);

    while (reloc < relocEnd && reloc->VirtualAddress && reloc->SizeOfBlock >= sizeof(IMAGE_BASE_RELOCATION)) {
        if (reinterpret_cast<uint8_t*>(reloc) + reloc->SizeOfBlock > reinterpret_cast<uint8_t*>(relocEnd)) {
            return false;
        }

        DWORD entryCount = (reloc->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
        auto* entries = reinterpret_cast<WORD*>(reloc + 1);

        for (DWORD i = 0; i < entryCount; ++i) {
            WORD type = entries[i] >> 12;
            WORD offset = entries[i] & 0x0FFF;
            size_t patchOff = static_cast<size_t>(reloc->VirtualAddress) + offset;

            switch (type) {
            case IMAGE_REL_BASED_ABSOLUTE:
                break;
            case IMAGE_REL_BASED_HIGHLOW:
                if (!RvaInImage(patchOff, sizeof(uint32_t), localImage.size())) return false;
                *reinterpret_cast<uint32_t*>(localImage.data() + patchOff) += static_cast<uint32_t>(delta);
                break;
            case IMAGE_REL_BASED_DIR64:
                if (!RvaInImage(patchOff, sizeof(uint64_t), localImage.size())) return false;
                *reinterpret_cast<uint64_t*>(localImage.data() + patchOff) += delta;
                break;
            default:
                return false;
            }
        }

        reloc = reinterpret_cast<PIMAGE_BASE_RELOCATION>(
            reinterpret_cast<uint8_t*>(reloc) + reloc->SizeOfBlock);
    }

    return true;
}

void* Injector::ResolveRemoteProc(MemoryManager& mm, void* moduleBase, PIMAGE_THUNK_DATA64 thunk,
                                  const uint8_t* localImage, size_t imageSize) {
    if (IMAGE_SNAP_BY_ORDINAL64(thunk->u1.Ordinal)) {
        return mm.GetRemoteExport(moduleBase, static_cast<WORD>(IMAGE_ORDINAL64(thunk->u1.Ordinal)));
    }

    size_t byNameRva = static_cast<size_t>(thunk->u1.AddressOfData);
    // Hint (WORD) + at least 1 char + NUL
    if (!RvaInImage(byNameRva, sizeof(WORD) + 2, imageSize)) return nullptr;

    auto* byName = reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(localImage + byNameRva);
    size_t nameOff = byNameRva + offsetof(IMAGE_IMPORT_BY_NAME, Name);
    bool terminated = false;
    for (size_t i = nameOff; i < imageSize; ++i) {
        if (localImage[i] == 0) {
            terminated = true;
            break;
        }
        if (i - nameOff > 512) break;
    }
    if (!terminated) return nullptr;

    return mm.GetRemoteExport(moduleBase, reinterpret_cast<const char*>(byName->Name));
}

bool Injector::ResolveThunkTable(MemoryManager& mm, void* moduleBase, std::vector<uint8_t>& localImage,
                                 DWORD namesRva, DWORD iatRva) {
    if (!RvaInImage(namesRva, sizeof(IMAGE_THUNK_DATA64), localImage.size())) return false;
    if (!RvaInImage(iatRva, sizeof(IMAGE_THUNK_DATA64), localImage.size())) return false;

    auto* names = reinterpret_cast<PIMAGE_THUNK_DATA64>(localImage.data() + namesRva);
    auto* iat = reinterpret_cast<PIMAGE_THUNK_DATA64>(localImage.data() + iatRva);

    for (size_t ti = 0; ti < kMaxThunksPerModule; ++ti, ++names, ++iat) {
        size_t nameOff = static_cast<size_t>(reinterpret_cast<uint8_t*>(names) - localImage.data());
        size_t iatOff = static_cast<size_t>(reinterpret_cast<uint8_t*>(iat) - localImage.data());
        if (!RvaInImage(nameOff, sizeof(IMAGE_THUNK_DATA64), localImage.size())) return false;
        if (!RvaInImage(iatOff, sizeof(IMAGE_THUNK_DATA64), localImage.size())) return false;
        if (names->u1.AddressOfData == 0) return true;

        void* fn = ResolveRemoteProc(mm, moduleBase, names, localImage.data(), localImage.size());
        if (!fn) return false;
        iat->u1.Function = reinterpret_cast<ULONGLONG>(fn);
    }
    return false; // unterminated thunk list
}

bool Injector::ResolveImportsRemote(MemoryManager& mm, std::vector<uint8_t>& localImage, PIMAGE_NT_HEADERS64 nt) {
    const auto& importDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!importDir.VirtualAddress || !importDir.Size) return true;
    if (!DirInImage(importDir, localImage.size())) return false;

    size_t dirEnd = static_cast<size_t>(importDir.VirtualAddress) + importDir.Size;
    auto* importDesc = reinterpret_cast<PIMAGE_IMPORT_DESCRIPTOR>(localImage.data() + importDir.VirtualAddress);
    bool sawTerminator = false;

    for (size_t di = 0; di < kMaxImportDescriptors; ++di, ++importDesc) {
        if (reinterpret_cast<uint8_t*>(importDesc + 1) > localImage.data() + dirEnd) return false;
        if (importDesc->Name == 0) {
            sawTerminator = true;
            break;
        }

        std::string modName;
        if (!ReadCString(localImage.data(), localImage.size(), importDesc->Name, modName)) return false;

        void* hMod = mm.LoadRemoteModule(NormalizeModuleName(modName.c_str()).c_str());
        if (!hMod) {
            std::cerr << "[-] Failed to load remote module: " << modName << std::endl;
            return false;
        }

        DWORD oftRva = importDesc->OriginalFirstThunk ? importDesc->OriginalFirstThunk : importDesc->FirstThunk;
        if (!ResolveThunkTable(mm, hMod, localImage, oftRva, importDesc->FirstThunk)) return false;
    }
    return sawTerminator;
}

bool Injector::ResolveDelayImportsRemote(MemoryManager& mm, std::vector<uint8_t>& localImage, PIMAGE_NT_HEADERS64 nt) {
    const auto& delayDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
    if (!delayDir.VirtualAddress || !delayDir.Size) return true;
    if (!DirInImage(delayDir, localImage.size())) return false;

    size_t dirEnd = static_cast<size_t>(delayDir.VirtualAddress) + delayDir.Size;
    auto* desc = reinterpret_cast<PIMAGE_DELAYLOAD_DESCRIPTOR>(localImage.data() + delayDir.VirtualAddress);
    bool sawTerminator = false;

    for (size_t di = 0; di < kMaxImportDescriptors; ++di, ++desc) {
        if (reinterpret_cast<uint8_t*>(desc + 1) > localImage.data() + dirEnd) return false;
        if (desc->DllNameRVA == 0) {
            sawTerminator = true;
            break;
        }

        std::string modName;
        if (!ReadCString(localImage.data(), localImage.size(), desc->DllNameRVA, modName)) return false;

        void* hMod = mm.LoadRemoteModule(NormalizeModuleName(modName.c_str()).c_str());
        if (!hMod) {
            std::cerr << "[-] Failed to load delay module: " << modName << std::endl;
            return false;
        }

        if (desc->ModuleHandleRVA) {
            if (!RvaInImage(desc->ModuleHandleRVA, sizeof(HMODULE), localImage.size())) return false;
            *reinterpret_cast<HMODULE*>(localImage.data() + desc->ModuleHandleRVA) =
                reinterpret_cast<HMODULE>(hMod);
        }

        if (!ResolveThunkTable(mm, hMod, localImage, desc->ImportNameTableRVA, desc->ImportAddressTableRVA)) {
            return false;
        }
    }
    return sawTerminator;
}

Protection Injector::SectionProtection(DWORD characteristics) {
    const bool exec = (characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
    const bool read = (characteristics & IMAGE_SCN_MEM_READ) != 0;
    const bool write = (characteristics & IMAGE_SCN_MEM_WRITE) != 0;

    if (exec && write) return Protection::ExecuteReadWrite;
    if (exec && read) return Protection::ExecuteRead;
    if (exec) return Protection::Execute;
    if (write) return Protection::ReadWrite;
    if (read) return Protection::ReadOnly;
    return Protection::NoAccess;
}

bool Injector::RunTlsCallbacks(MemoryManager& mm, void* remoteBase,
                               const std::vector<uint8_t>& localImage, PIMAGE_NT_HEADERS64 nt) {
    const auto& tlsDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS];
    if (!tlsDir.VirtualAddress || !tlsDir.Size) return true;
    if (!DirInImage(tlsDir, localImage.size())) return false;
    if (tlsDir.Size < sizeof(IMAGE_TLS_DIRECTORY64)) return false;

    auto* tls = reinterpret_cast<const IMAGE_TLS_DIRECTORY64*>(localImage.data() + tlsDir.VirtualAddress);
    if (!tls->AddressOfCallBacks) return true;

    uintptr_t remoteBaseU = reinterpret_cast<uintptr_t>(remoteBase);
    if (tls->AddressOfCallBacks < remoteBaseU) return false;

    size_t cbOff = static_cast<size_t>(tls->AddressOfCallBacks - remoteBaseU);
    if (!RvaInImage(cbOff, sizeof(ULONGLONG), localImage.size())) return false;

    const ULONGLONG* cbs = reinterpret_cast<const ULONGLONG*>(localImage.data() + cbOff);
    for (size_t i = 0; i < kMaxTlsCallbacks; ++i) {
        size_t entryOff = cbOff + i * sizeof(ULONGLONG);
        if (!RvaInImage(entryOff, sizeof(ULONGLONG), localImage.size())) return false;
        if (cbs[i] == 0) return true;

        ULONG_PTR ignored = 0;
        if (!mm.RemoteCall(reinterpret_cast<void*>(static_cast<uintptr_t>(cbs[i])), &ignored,
                           reinterpret_cast<ULONG_PTR>(remoteBase),
                           DLL_PROCESS_ATTACH, 0)) {
            return false;
        }
    }
    return false; // unterminated callback list
}

bool Injector::RegisterExceptionTable(MemoryManager& mm, void* remoteBase, PIMAGE_NT_HEADERS64 nt) {
    const auto& exDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (!exDir.VirtualAddress || !exDir.Size) return true;

    void* ntdll = mm.GetRemoteModule(L"ntdll.dll");
    if (!ntdll) return false;

    void* pAdd = mm.GetRemoteExport(ntdll, "RtlAddFunctionTable");
    if (!pAdd) return false;

    void* table = static_cast<uint8_t*>(remoteBase) + exDir.VirtualAddress;
    DWORD count = exDir.Size / sizeof(RUNTIME_FUNCTION);

    ULONG_PTR ok = 0;
    if (!mm.RemoteCall(pAdd, &ok,
                       reinterpret_cast<ULONG_PTR>(table),
                       count,
                       reinterpret_cast<ULONG_PTR>(remoteBase))) {
        return false;
    }
    return ok != 0;
}

bool Injector::CallDllMain(MemoryManager& mm, void* remoteBase, void* entryPoint) {
    ULONG_PTR result = 0;
    if (!mm.RemoteCall(entryPoint, &result,
                       reinterpret_cast<ULONG_PTR>(remoteBase),
                       DLL_PROCESS_ATTACH,
                       0)) {
        return false;
    }
    return result != 0;
}

DWORD Injector::ProcessIdOf(HANDLE hProcess) {
    if (!hProcess || hProcess == GetCurrentProcess()) {
        return GetCurrentProcessId();
    }
    return GetProcessId(hProcess);
}

HANDLE Injector::FindTargetThread(HANDLE hProcess) {
    DWORD pid = ProcessIdOf(hProcess);
    if (!pid) return nullptr;

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return nullptr;

    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    HANDLE best = nullptr;

    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID != pid) continue;
            // Prefer a non-current thread when injecting into self
            if (te.th32ThreadID == GetCurrentThreadId()) continue;

            HANDLE hThread = OpenThread(
                THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
                    THREAD_QUERY_INFORMATION | THREAD_SET_INFORMATION,
                FALSE,
                te.th32ThreadID);
            if (hThread) {
                best = hThread;
                break;
            }
        } while (Thread32Next(snap, &te));
    }

    CloseHandle(snap);
    return best;
}

namespace {

#pragma pack(push, 1)
// Call remoteFn(a1,a2,a3) then jump back to original RIP.
// Aligns RSP (hijack can land mid-frame) and restores it afterwards.
struct HijackCallStub {
    uint8_t  saveRsp[3]{ 0x49, 0x89, 0xE3 };                 // mov r11, rsp
    uint8_t  alignRsp[4]{ 0x48, 0x83, 0xE4, 0xF0 };          // and rsp, -16
    uint8_t  shadow[4]{ 0x48, 0x83, 0xEC, 0x20 };            // sub rsp, 0x20
    uint8_t  b0[2]{ 0x48, 0xB9 }; uint64_t rcx = 0;          // mov rcx, a1
    uint8_t  b1[2]{ 0x48, 0xBA }; uint64_t rdx = 0;          // mov rdx, a2
    uint8_t  b2[2]{ 0x49, 0xB8 }; uint64_t r8 = 0;           // mov r8, a3
    uint8_t  b3[2]{ 0x49, 0xBA }; uint64_t fn = 0;           // mov r10, fn
    uint8_t  callFn[3]{ 0x41, 0xFF, 0xD2 };                  // call r10
    uint8_t  restoreRsp[3]{ 0x4C, 0x89, 0xDC };              // mov rsp, r11
    uint8_t  b7[2]{ 0x48, 0xB8 }; uint64_t rip = 0;          // mov rax, origRip
    uint8_t  jmpRax[2]{ 0xFF, 0xE0 };                        // jmp rax
};

// APC wrapper: override APC args with our a1/a2/a3, call fn, ret.
struct ApcCallStub {
    uint8_t  b0[2]{ 0x48, 0xB9 }; uint64_t rcx = 0;
    uint8_t  b1[2]{ 0x48, 0xBA }; uint64_t rdx = 0;
    uint8_t  b2[2]{ 0x49, 0xB8 }; uint64_t r8 = 0;
    uint8_t  b3[2]{ 0x49, 0xBA }; uint64_t fn = 0;
    uint8_t  b4[4]{ 0x48, 0x83, 0xEC, 0x28 };
    uint8_t  b5[3]{ 0x41, 0xFF, 0xD2 };
    uint8_t  b6[4]{ 0x48, 0x83, 0xC4, 0x28 };
    uint8_t  ret{ 0xC3 };
};
#pragma pack(pop)

// QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC — fires without alertable wait (Win10 19H1+)
constexpr ULONG kSpecialUserApc = 0x1;

bool ReadRemoteImageSize(MemoryManager& mm, void* moduleBase, size_t& outSize) {
    IMAGE_DOS_HEADER dos{};
    if (!mm.Read(moduleBase, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) {
        return false;
    }
    IMAGE_NT_HEADERS64 nt{};
    if (!mm.Read(static_cast<uint8_t*>(moduleBase) + dos.e_lfanew, &nt, sizeof(nt))) {
        return false;
    }
    if (nt.Signature != IMAGE_NT_SIGNATURE || nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }
    outSize = nt.OptionalHeader.SizeOfImage;
    return outSize != 0;
}

} // namespace

bool Injector::PrepareImage(MemoryManager& mm, const std::string& dllPath, void* forcedBase,
                            std::vector<uint8_t>& localImage, PIMAGE_NT_HEADERS64& localNt,
                            void*& remoteBase, bool& allocatedRemote) {
    allocatedRemote = false;
    remoteBase = nullptr;
    localNt = nullptr;

    std::ifstream file(dllPath, std::ios::binary | std::ios::ate);
    if (!file.is_open()) return false;

    std::streamsize fileSize = file.tellg();
    if (fileSize <= 0) return false;
    file.seekg(0, std::ios::beg);

    std::vector<uint8_t> fileBuf(static_cast<size_t>(fileSize));
    if (!file.read(reinterpret_cast<char*>(fileBuf.data()), fileSize)) return false;

    PEHeader header;
    try {
        header = ParsePE(fileBuf);
    } catch (const std::exception& e) {
        std::cerr << "[-] PE Parse error: " << e.what() << std::endl;
        return false;
    }

    PIMAGE_NT_HEADERS64 nt = header.nt_headers;
    size_t imageSize = nt->OptionalHeader.SizeOfImage;
    if (imageSize == 0 || imageSize > 0x10000000) return false; // 256 MiB cap

    if (forcedBase) {
        size_t hostSize = 0;
        if (!ReadRemoteImageSize(mm, forcedBase, hostSize) || imageSize > hostSize) {
            std::cerr << "[-] Payload larger than host module (" << imageSize
                      << " > " << hostSize << ")" << std::endl;
            return false;
        }
        remoteBase = forcedBase;
    }

    localImage.assign(imageSize, 0);
    try {
        MapSections(localImage, fileBuf, nt);
    } catch (const std::exception& e) {
        std::cerr << "[-] MapSections error: " << e.what() << std::endl;
        return false;
    }

    localNt = reinterpret_cast<PIMAGE_NT_HEADERS64>(
        localImage.data() + header.dos_header->e_lfanew);

    if (!remoteBase) {
        void* preferred = reinterpret_cast<void*>(localNt->OptionalHeader.ImageBase);
        remoteBase = mm.Alloc(imageSize, Protection::ReadWrite, preferred);
        if (!remoteBase) return false;
        allocatedRemote = true;
    }

    uintptr_t delta = reinterpret_cast<uintptr_t>(remoteBase) -
                      static_cast<uintptr_t>(localNt->OptionalHeader.ImageBase);

    if (!ApplyRelocations(localImage, localNt, delta)) {
        std::cerr << "[-] Relocation failed" << std::endl;
        return false;
    }

    if (!ResolveImportsRemote(mm, localImage, localNt)) {
        std::cerr << "[-] Import resolution failed" << std::endl;
        return false;
    }

    if (!ResolveDelayImportsRemote(mm, localImage, localNt)) {
        std::cerr << "[-] Delay-import resolution failed" << std::endl;
        return false;
    }

    localNt->OptionalHeader.ImageBase = reinterpret_cast<ULONGLONG>(remoteBase);
    return true;
}

bool Injector::ActivateImage(MemoryManager& mm, void* remoteBase,
                             std::vector<uint8_t>& localImage, PIMAGE_NT_HEADERS64 localNt) {
    size_t imageSize = localImage.size();

    // Host may be RX — lift to RW before the overwrite (module stomping)
    if (!mm.Protect(remoteBase, imageSize, Protection::ReadWrite)) {
        return false;
    }

    if (!mm.Write(remoteBase, localImage.data(), imageSize)) {
        return false;
    }

    PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(localNt);
    for (WORD i = 0; i < localNt->FileHeader.NumberOfSections; ++i) {
        size_t secSize = (std::max)(section[i].Misc.VirtualSize, section[i].SizeOfRawData);
        if (secSize == 0) continue;

        void* secAddr = static_cast<uint8_t*>(remoteBase) + section[i].VirtualAddress;
        if (!mm.Protect(secAddr, secSize, SectionProtection(section[i].Characteristics))) {
            return false;
        }
    }

    mm.Protect(remoteBase, localNt->OptionalHeader.SizeOfHeaders, Protection::ReadOnly);

    if (!RegisterExceptionTable(mm, remoteBase, localNt)) {
        std::cerr << "[-] RtlAddFunctionTable failed" << std::endl;
        return false;
    }

    if (!RunTlsCallbacks(mm, remoteBase, localImage, localNt)) {
        std::cerr << "[-] TLS callbacks failed" << std::endl;
        return false;
    }

    if (localNt->OptionalHeader.AddressOfEntryPoint != 0) {
        void* entry = static_cast<uint8_t*>(remoteBase) + localNt->OptionalHeader.AddressOfEntryPoint;
        if (!CallDllMain(mm, remoteBase, entry)) {
            std::cerr << "[-] DllMain returned FALSE or call failed" << std::endl;
            return false;
        }
    }

    return true;
}

bool Injector::InjectManualMap(MemoryManager& mm, HANDLE /*hProcess*/, const std::string& dllPath) {
    std::vector<uint8_t> localImage;
    PIMAGE_NT_HEADERS64 localNt = nullptr;
    void* remoteBase = nullptr;
    bool allocated = false;

    if (!PrepareImage(mm, dllPath, nullptr, localImage, localNt, remoteBase, allocated)) {
        if (allocated && remoteBase) mm.Dealloc(remoteBase);
        return false;
    }

    if (!ActivateImage(mm, remoteBase, localImage, localNt)) {
        if (allocated && remoteBase) mm.Dealloc(remoteBase);
        return false;
    }

    return true;
}

bool Injector::InjectThreadHijack(MemoryManager& mm, HANDLE hProcess, void* remoteFn,
                                  ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3,
                                  HANDLE hTargetThread) {
    if (!remoteFn) return false;

    const bool ownsThread = (hTargetThread == nullptr);
    HANDLE hThread = hTargetThread ? hTargetThread : FindTargetThread(hProcess);
    if (!hThread) {
        std::cerr << "[-] FindTargetThread failed" << std::endl;
        return false;
    }

    bool ok = false;
    void* remoteStub = nullptr;

    do {
        ULONG prev = 0;
        if (mm.Syscall("NtSuspendThread", hThread, &prev) != 0) break;

        alignas(16) CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_FULL;
        if (mm.Syscall("NtGetContextThread", hThread, &ctx) != 0) {
            mm.Syscall("NtResumeThread", hThread, &prev);
            break;
        }

        HijackCallStub stub{};
        stub.rcx = a1;
        stub.rdx = a2;
        stub.r8 = a3;
        stub.fn = reinterpret_cast<uint64_t>(remoteFn);
        stub.rip = ctx.Rip;

        remoteStub = mm.Alloc(sizeof(stub), Protection::ReadWrite);
        if (!remoteStub) {
            mm.Syscall("NtResumeThread", hThread, &prev);
            break;
        }

        if (!mm.Write(remoteStub, &stub, sizeof(stub)) ||
            !mm.Protect(remoteStub, sizeof(stub), Protection::ExecuteRead)) {
            mm.Dealloc(remoteStub);
            remoteStub = nullptr;
            mm.Syscall("NtResumeThread", hThread, &prev);
            break;
        }

        ctx.ContextFlags = CONTEXT_CONTROL;
        ctx.Rip = reinterpret_cast<DWORD64>(remoteStub);
        if (mm.Syscall("NtSetContextThread", hThread, &ctx) != 0) {
            mm.Dealloc(remoteStub);
            remoteStub = nullptr;
            mm.Syscall("NtResumeThread", hThread, &prev);
            break;
        }

        if (mm.Syscall("NtResumeThread", hThread, &prev) != 0) break;
        ok = true;
    } while (false);

    // Stub must stay resident until the hijacked thread finishes the call.
    (void)remoteStub;

    if (ownsThread) CloseHandle(hThread);
    return ok;
}

bool Injector::InjectAPC(MemoryManager& mm, HANDLE hProcess, void* remoteFn,
                         ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3,
                         HANDLE hTargetThread) {
    if (!remoteFn) return false;

    const bool ownsThread = (hTargetThread == nullptr);
    HANDLE hThread = hTargetThread ? hTargetThread : FindTargetThread(hProcess);
    if (!hThread) {
        std::cerr << "[-] FindTargetThread failed" << std::endl;
        return false;
    }

    ApcCallStub stub{};
    stub.rcx = a1;
    stub.rdx = a2;
    stub.r8 = a3;
    stub.fn = reinterpret_cast<uint64_t>(remoteFn);

    void* remoteStub = mm.Alloc(sizeof(stub), Protection::ReadWrite);
    if (!remoteStub) {
        if (ownsThread) CloseHandle(hThread);
        return false;
    }

    bool ok = false;
    do {
        if (!mm.Write(remoteStub, &stub, sizeof(stub))) break;
        if (!mm.Protect(remoteStub, sizeof(stub), Protection::ExecuteRead)) break;

        NTSTATUS status = static_cast<NTSTATUS>(0xC0000002); // STATUS_NOT_IMPLEMENTED
        try {
            // Prefer special user APC (no alertable wait required, Win10 19H1+)
            status = mm.Syscall(
                "NtQueueApcThreadEx2",
                hThread,
                nullptr,
                reinterpret_cast<void*>(static_cast<uintptr_t>(kSpecialUserApc)),
                remoteStub,
                nullptr,
                nullptr,
                nullptr);
        } catch (const std::exception&) {
            status = static_cast<NTSTATUS>(0xC0000002);
        }

        if (status != 0) {
            // Classic APC — target must enter an alertable wait
            status = mm.Syscall(
                "NtQueueApcThread",
                hThread,
                remoteStub,
                nullptr,
                nullptr,
                nullptr);
            if (status != 0) break;
            mm.Syscall("NtAlertThread", hThread);
        }

        ok = true;
    } while (false);

    if (!ok) mm.Dealloc(remoteStub);
    // On success, leave stub allocated until APC runs.

    if (ownsThread) CloseHandle(hThread);
    return ok;
}

bool Injector::InjectModuleStomp(MemoryManager& mm, HANDLE /*hProcess*/,
                                 const std::string& targetModuleName, const std::string& dllPath) {
    if (targetModuleName.empty() || dllPath.empty()) return false;

    std::wstring hostName = NormalizeModuleName(targetModuleName.c_str());
    void* hostBase = mm.GetRemoteModule(hostName.c_str());
    if (!hostBase) {
        hostBase = mm.LoadRemoteModule(hostName.c_str());
    }
    if (!hostBase) {
        std::cerr << "[-] Host module not found / failed to load: " << targetModuleName << std::endl;
        return false;
    }

    std::vector<uint8_t> localImage;
    PIMAGE_NT_HEADERS64 localNt = nullptr;
    void* remoteBase = nullptr;
    bool allocated = false;

    if (!PrepareImage(mm, dllPath, hostBase, localImage, localNt, remoteBase, allocated)) {
        return false;
    }

    // Module stomping never allocates — allocated must stay false
    if (allocated) {
        mm.Dealloc(remoteBase);
        return false;
    }

    if (!ActivateImage(mm, remoteBase, localImage, localNt)) {
        return false;
    }

    return true;
}

} // namespace qmem
