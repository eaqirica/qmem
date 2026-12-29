#include <qmem/qmem.hpp>
#include <stdexcept>
#include <sstream>
#include <fstream>
#include <algorithm>
#include <cstring>
#include <cstdlib>
#include <climits>
#include <cwctype>

namespace qmem {

extern "C" NTSTATUS indirect_syscall(
    uint32_t ssn, void* gadget,
    void* a1, void* a2, void* a3, void* a4,
    void* a5, void* a6, void* a7, void* a8,
    void* a9, void* a10, void* a11);

namespace {

constexpr size_t kStubStride = 0x20;
constexpr size_t kMaxRemoteStringBytes = 64 * 1024;       // 64 KiB
constexpr size_t kMaxExportEntries = 1'000'000;           // ~4–8 MiB of tables
constexpr size_t kMaxPatternScanBytes = 64 * 1024 * 1024; // 64 MiB
constexpr int kMaxExportForwardDepth = 8;
constexpr THREADINFOCLASS kThreadBasicInformation = static_cast<THREADINFOCLASS>(0);
constexpr PROCESSINFOCLASS kProcessBasicInformation = static_cast<PROCESSINFOCLASS>(0);

bool ValidPeOffset(LONG lfanew) {
    return lfanew >= static_cast<LONG>(sizeof(IMAGE_DOS_HEADER)) &&
           static_cast<ULONG>(lfanew) < 0x10000000u;
}

bool LocalImageNt(void* base, IMAGE_NT_HEADERS64*& nt, size_t& imageSize) {
    auto* dos = reinterpret_cast<PIMAGE_DOS_HEADER>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || !ValidPeOffset(dos->e_lfanew)) return false;

    nt = reinterpret_cast<PIMAGE_NT_HEADERS64>(static_cast<uint8_t*>(base) + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;

    imageSize = nt->OptionalHeader.SizeOfImage;
    return true;
}

bool IsCleanSyscallStub(const unsigned char* p) {
    return p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8;
}

uint32_t ReadSsnFromStub(const unsigned char* p) {
    return *reinterpret_cast<const uint32_t*>(p + 4);
}

void EnsureDllExt(std::wstring& mod) {
    if (mod.size() < 4 || mod.compare(mod.size() - 4, 4, L".dll") != 0) {
        mod += L".dll";
    }
}

#pragma pack(push, 1)
struct RemoteCallStub {
    // mov rcx, imm64
    uint8_t  b0[2]{ 0x48, 0xB9 }; uint64_t rcx = 0;
    // mov rdx, imm64
    uint8_t  b1[2]{ 0x48, 0xBA }; uint64_t rdx = 0;
    // mov r8, imm64
    uint8_t  b2[2]{ 0x49, 0xB8 }; uint64_t r8 = 0;
    // mov r9, imm64
    uint8_t  b3[2]{ 0x49, 0xB9 }; uint64_t r9 = 0;
    // mov r10, fn
    uint8_t  b4[2]{ 0x49, 0xBA }; uint64_t fn = 0;
    // mov r11, result*
    uint8_t  b5[2]{ 0x49, 0xBB }; uint64_t result = 0;
    // sub rsp, 0x28
    uint8_t  b6[4]{ 0x48, 0x83, 0xEC, 0x28 };
    // call r10
    uint8_t  b7[3]{ 0x41, 0xFF, 0xD2 };
    // mov [r11], rax
    uint8_t  b8[3]{ 0x49, 0x89, 0x03 };
    // add rsp, 0x28
    uint8_t  b9[4]{ 0x48, 0x83, 0xC4, 0x28 };
    // ret
    uint8_t  ret{ 0xC3 };
};

// jmp qword ptr [rip+0]; dq dest  — absolute x64 jump, no GPRs clobbered
struct AbsJmp {
    uint8_t  opcode[6]{ 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t dest = 0;
};
#pragma pack(pop)

static_assert(sizeof(AbsJmp) == kHookJumpSize, "AbsJmp size must match kHookJumpSize");

// Natural alignment — pack(1) would break PEB/TEB pointer offsets on x64
struct ThreadBasicInfo {
    NTSTATUS ExitStatus;
    PVOID TebBaseAddress;
    CLIENT_ID ClientId;
    KAFFINITY AffinityMask;
    KPRIORITY Priority;
    KPRIORITY BasePriority;
};

struct ProcessBasicInfo {
    NTSTATUS ExitStatus;
    PPEB PebBaseAddress;
    ULONG_PTR AffinityMask;
    KPRIORITY BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
};

std::wstring ToLower(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](wchar_t c) { return static_cast<wchar_t>(towlower(c)); });
    return s;
}

} // namespace

MemoryManager::MemoryManager(HANDLE process)
    : m_process(process), m_ntdll_base(nullptr), m_syscall_gadget(nullptr) {
    HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
    if (!hNtdll) {
        throw std::runtime_error("Failed to get ntdll handle");
    }
    m_ntdll_base = hNtdll;
    m_syscall_gadget = FindGadget();
    if (!m_syscall_gadget) {
        throw std::runtime_error("Failed to find syscall gadget in ntdll");
    }
}

void* MemoryManager::FindGadget() {
    IMAGE_NT_HEADERS64* nt = nullptr;
    size_t imageSize = 0;
    if (!LocalImageNt(m_ntdll_base, nt, imageSize)) return nullptr;

    auto* p = static_cast<unsigned char*>(m_ntdll_base);

    // Scan only the first executable section (.text) — the byte pattern
    // 0F 05 C3 can also appear as data elsewhere in the image.
    const size_t secOff = static_cast<size_t>(
        reinterpret_cast<uint8_t*>(nt) - p) +
        offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
        nt->FileHeader.SizeOfOptionalHeader;
    const size_t secBytes = static_cast<size_t>(nt->FileHeader.NumberOfSections) *
                            sizeof(IMAGE_SECTION_HEADER);
    if (secOff <= imageSize && secBytes <= imageSize - secOff) {
        auto* sec = reinterpret_cast<PIMAGE_SECTION_HEADER>(p + secOff);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            if (!(sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
            size_t start = sec[i].VirtualAddress;
            size_t end = start + sec[i].Misc.VirtualSize;
            if (end > imageSize) end = imageSize;
            if (start < end) {
                for (size_t j = start; j + 3 <= end; ++j) {
                    if (p[j] == 0x0F && p[j + 1] == 0x05 && p[j + 2] == 0xC3)
                        return &p[j];
                }
            }
            return nullptr; // first executable section only
        }
    }

    // Fallback: whole image (section table unusable)
    for (size_t i = 0; i + 3 <= imageSize; ++i) {
        if (p[i] == 0x0F && p[i + 1] == 0x05 && p[i + 2] == 0xC3)
            return &p[i];
    }
    return nullptr;
}

uint32_t MemoryManager::GetSsn(const std::string& function_name) {
    std::lock_guard<std::mutex> lock(m_ssn_mutex);
    auto it = m_ssn_cache.find(function_name);
    if (it != m_ssn_cache.end()) return it->second;

    void* func_addr = reinterpret_cast<void*>(
        GetProcAddress(static_cast<HMODULE>(m_ntdll_base), function_name.c_str()));
    if (!func_addr) {
        throw std::runtime_error("Failed to find function: " + function_name);
    }

    auto* p = static_cast<unsigned char*>(func_addr);
    uint32_t ssn = 0;

    if (IsCleanSyscallStub(p)) {
        ssn = ReadSsnFromStub(p);
    } else {
        IMAGE_NT_HEADERS64* nt = nullptr;
        size_t imageSize = 0;
        if (!LocalImageNt(m_ntdll_base, nt, imageSize)) {
            throw std::runtime_error("Invalid ntdll PE header");
        }

        auto* base = static_cast<unsigned char*>(m_ntdll_base);
        size_t offset = static_cast<size_t>(p - base);
        bool found = false;

        for (size_t i = 1; i < 512; ++i) {
            size_t up = offset + i * kStubStride;
            if (up + 8 <= imageSize && IsCleanSyscallStub(base + up)) {
                ssn = ReadSsnFromStub(base + up) - static_cast<uint32_t>(i);
                found = true;
                break;
            }
            if (offset >= i * kStubStride) {
                size_t down = offset - i * kStubStride;
                if (IsCleanSyscallStub(base + down)) {
                    ssn = ReadSsnFromStub(base + down) + static_cast<uint32_t>(i);
                    found = true;
                    break;
                }
            }
        }
        if (!found) {
            throw std::runtime_error("Failed to resolve SSN (hooked stub): " + function_name);
        }
    }

    m_ssn_cache.emplace(function_name, ssn);
    return ssn;
}

NTSTATUS MemoryManager::Syscall(const char* name,
                                void* a1, void* a2, void* a3, void* a4,
                                void* a5, void* a6, void* a7, void* a8,
                                void* a9, void* a10, void* a11) {
    return indirect_syscall(GetSsn(name), m_syscall_gadget,
                            a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11);
}

Result<void*> MemoryManager::AllocEx(size_t size, Protection protection, void* preferred) {
    constexpr const char* kCtx = "MemoryManager::Alloc";
    if (size == 0)
        return Result<void*>::Err(MakeError("size must be non-zero", kCtx));

    void* base_address = preferred;
    size_t region_size = size;
    uint32_t prot = static_cast<uint32_t>(protection);

    NTSTATUS status = Syscall("NtAllocateVirtualMemory",
                              m_process, &base_address, nullptr, &region_size,
                              reinterpret_cast<void*>(static_cast<uintptr_t>(MEM_COMMIT | MEM_RESERVE)),
                              reinterpret_cast<void*>(static_cast<uintptr_t>(prot)));

    if (status != 0) {
        if (!preferred) {
            return Result<void*>::Err(
                MakeError(status, "NtAllocateVirtualMemory failed", kCtx));
        }
        base_address = nullptr;
        region_size = size;
        status = Syscall("NtAllocateVirtualMemory",
                         m_process, &base_address, nullptr, &region_size,
                         reinterpret_cast<void*>(static_cast<uintptr_t>(MEM_COMMIT | MEM_RESERVE)),
                         reinterpret_cast<void*>(static_cast<uintptr_t>(prot)));
        if (status != 0) {
            return Result<void*>::Err(
                MakeError(status, "NtAllocateVirtualMemory failed (fallback)", kCtx));
        }
    }
    return Result<void*>::Ok(base_address);
}

void* MemoryManager::Alloc(size_t size, Protection protection, void* preferred) {
    auto r = AllocEx(size, protection, preferred);
    return r ? r.value() : nullptr;
}

Result<void> MemoryManager::DeallocEx(void* address, size_t /*size*/) {
    constexpr const char* kCtx = "MemoryManager::Dealloc";
    if (!address)
        return Result<void>::Err(MakeError("address is null", kCtx));

    void* base_address = address;
    size_t region_size = 0;
    NTSTATUS status = Syscall("NtFreeVirtualMemory",
                              m_process, &base_address, &region_size,
                              reinterpret_cast<void*>(static_cast<uintptr_t>(MEM_RELEASE)));
    if (status != 0)
        return Result<void>::Err(MakeError(status, "NtFreeVirtualMemory failed", kCtx));
    return Result<void>::Ok();
}

void MemoryManager::Dealloc(void* address, size_t size) {
    (void)DeallocEx(address, size);
}

Result<void> MemoryManager::ReadEx(void* source, void* destination, size_t size) {
    constexpr const char* kCtx = "MemoryManager::Read";
    if (!source || !destination || size == 0)
        return Result<void>::Err(MakeError("invalid arguments", kCtx));

    size_t bytes_read = 0;
    NTSTATUS status = Syscall("NtReadVirtualMemory",
                              m_process, source, destination,
                              reinterpret_cast<void*>(static_cast<uintptr_t>(size)),
                              &bytes_read);
    if (status != 0)
        return Result<void>::Err(MakeError(status, "NtReadVirtualMemory failed", kCtx));
    if (bytes_read != size)
        return Result<void>::Err(MakeError("short read", kCtx));
    return Result<void>::Ok();
}

bool MemoryManager::Read(void* source, void* destination, size_t size) {
    return static_cast<bool>(ReadEx(source, destination, size));
}

Result<void> MemoryManager::WriteEx(void* destination, const void* source, size_t size) {
    constexpr const char* kCtx = "MemoryManager::Write";
    if (!destination || !source || size == 0)
        return Result<void>::Err(MakeError("invalid arguments", kCtx));

    size_t bytes_written = 0;
    NTSTATUS status = Syscall("NtWriteVirtualMemory",
                              m_process, destination, const_cast<void*>(source),
                              reinterpret_cast<void*>(static_cast<uintptr_t>(size)),
                              &bytes_written);
    if (status != 0)
        return Result<void>::Err(MakeError(status, "NtWriteVirtualMemory failed", kCtx));
    if (bytes_written != size)
        return Result<void>::Err(MakeError("short write", kCtx));
    return Result<void>::Ok();
}

bool MemoryManager::Write(void* destination, const void* source, size_t size) {
    return static_cast<bool>(WriteEx(destination, source, size));
}

Result<void> MemoryManager::ProtectRawEx(void* address, size_t size, uint32_t protection,
                                         uint32_t* out_old_protection) {
    constexpr const char* kCtx = "MemoryManager::Protect";
    if (!address || size == 0)
        return Result<void>::Err(MakeError("invalid arguments", kCtx));

    uint32_t old_protect = 0;
    void* base_address = address;
    size_t region_size = size;
    NTSTATUS status = Syscall("NtProtectVirtualMemory",
                              m_process, &base_address, &region_size,
                              reinterpret_cast<void*>(static_cast<uintptr_t>(protection)),
                              &old_protect);
    if (status != 0)
        return Result<void>::Err(MakeError(status, "NtProtectVirtualMemory failed", kCtx));
    if (out_old_protection)
        *out_old_protection = old_protect;
    return Result<void>::Ok();
}

bool MemoryManager::ProtectRaw(void* address, size_t size, uint32_t protection,
                               uint32_t* out_old_protection) {
    return static_cast<bool>(ProtectRawEx(address, size, protection, out_old_protection));
}

Result<void> MemoryManager::ProtectEx(void* address, size_t size, Protection protection,
                                      uint32_t* out_old_protection) {
    return ProtectRawEx(address, size, static_cast<uint32_t>(protection), out_old_protection);
}

bool MemoryManager::Protect(void* address, size_t size, Protection protection,
                            uint32_t* out_old_protection) {
    return static_cast<bool>(ProtectEx(address, size, protection, out_old_protection));
}

bool MemoryManager::ReplaceCode(void* target, const void* code, size_t size) {
    if (!target || !code || size == 0) return false;

    uint32_t old_protect = 0;
    if (!Protect(target, size, Protection::ExecuteReadWrite, &old_protect)) {
        return false;
    }

    bool ok = Write(target, code, size);
    // Restore previous protection (raw PAGE_* — may be outside Protection enum)
    ProtectRaw(target, size, old_protect);
    return ok;
}

namespace {

struct DecodedInsn {
    size_t length = 0;
    bool ripRelative = false;
    bool rel32Branch = false; // E8/E9
    bool shortBranch = false; // EB / Jcc short
    size_t dispOffset = 0;    // offset of disp32/rel32 within insn
    size_t immSize = 0;
};

bool IsRex(uint8_t b) { return (b & 0xF0) == 0x40; }

DecodedInsn DecodeInsn64Clean(const uint8_t* code, size_t maxLen) {
    DecodedInsn out{};
    if (!code || maxLen == 0) return out;

    size_t i = 0;
    bool has66 = false, has67 = false, rexW = false;

    while (i < maxLen) {
        uint8_t b = code[i];
        if (b == 0x66) { has66 = true; ++i; continue; }
        if (b == 0x67) { has67 = true; ++i; continue; }
        if (b == 0xF0 || b == 0xF2 || b == 0xF3) { ++i; continue; }
        if (IsRex(b)) { rexW = (b & 0x08) != 0; ++i; continue; }
        break;
    }
    if (i >= maxLen) return out;

    auto done = [&](size_t len) {
        out.length = len;
        return out;
    };

    uint8_t op = code[i++];

    if (op == 0x90 || op == 0xC3 || op == 0xCC || op == 0xC9 ||
        (op >= 0x50 && op <= 0x5F))
        return done(i);

    if (op == 0xC2 || op == 0xCA) { if (i + 2 > maxLen) return {}; return done(i + 2); } // ret imm16
    if (op >= 0xE0 && op <= 0xE3) { if (i + 1 > maxLen) return {}; return done(i + 1); } // loop/jcxz imm8
    if (op == 0xC8) { if (i + 3 > maxLen) return {}; return done(i + 3); }               // ENTER imm16, imm8

    if (op == 0xE8 || op == 0xE9) {
        if (i + 4 > maxLen) return {};
        out.rel32Branch = true;
        out.dispOffset = i;
        return done(i + 4);
    }
    if (op == 0xEB || (op >= 0x70 && op <= 0x7F)) {
        if (i + 1 > maxLen) return {};
        out.shortBranch = true;
        out.dispOffset = i;
        return done(i + 1);
    }
    if (op == 0x6A) { if (i + 1 > maxLen) return {}; return done(i + 1); }
    if (op == 0x68) { if (i + 4 > maxLen) return {}; return done(i + 4); }

    if (op >= 0xB0 && op <= 0xB7) { if (i + 1 > maxLen) return {}; return done(i + 1); }
    if (op >= 0xB8 && op <= 0xBF) {
        size_t imm = rexW ? 8 : (has66 ? 2 : 4);
        if (i + imm > maxLen) return {};
        return done(i + imm);
    }

    bool twoByte = false;
    size_t immAfter = 0;
    if (op == 0xC4) {
        // 3-byte VEX: byte1 = map/vvvv, byte2 = ModRM
        if (i + 2 > maxLen) return {};
        const uint8_t map = code[i] & 0x1F;
        ++i; // now pointing at ModRM
        immAfter = (map == 3) ? 1 : 0; // 0F 3A has imm8 after ModRM
        twoByte = true;
    } else if (op == 0xC5) {
        // 2-byte VEX: byte1 = ModRM (map always 0F)
        if (i + 1 > maxLen) return {};
        ++i; // now pointing at ModRM
        twoByte = true;
    } else if (op == 0x0F) {
        if (i >= maxLen) return {};
        op = code[i++];
        twoByte = true;
        if (op >= 0x80 && op <= 0x8F) {
            if (i + 4 > maxLen) return {};
            out.rel32Branch = true;
            out.dispOffset = i;
            return done(i + 4);
        }
        if (op == 0x38) {
            // 0F 38 xx: ModRM, no immediate
        } else if (op == 0x3A || op == 0xBA) {
            immAfter = 1; // 0F 3A / 0F BA: imm8 after ModRM
        }
    }

    // Immediate size after ModRM for group ops
    if (!twoByte) {
        if (op >= 0x80 && op <= 0x82) immAfter = has66 ? 2 : 4;
        else if (op == 0x83 || op == 0xC1 || op == 0xC0) immAfter = 1;
        else if (op == 0x69) immAfter = has66 ? 2 : 4;
        else if (op == 0x6B) immAfter = 1;
        else if (op == 0xF6 || op == 0xF7) immAfter = 0; // /0 and /1 (TEST) have imm — via reg below
        else if (op == 0xC6) immAfter = 1;
        else if (op == 0xC7) immAfter = has66 ? 2 : 4;
    }

    // Require ModRM for remaining
    if (i >= maxLen) return {};
    uint8_t modrm = code[i++];
    uint8_t mod = (modrm >> 6) & 3;
    uint8_t reg = (modrm >> 3) & 7;
    uint8_t rm = modrm & 7;

    if (!twoByte && op == 0xF6 && reg <= 1) immAfter = 1;
    if (!twoByte && op == 0xF7 && reg <= 1) immAfter = has66 ? 2 : 4;

    if (mod != 3 && rm == 4 && !has67) {
        if (i >= maxLen) return {};
        uint8_t sib = code[i++];
        uint8_t base = sib & 7;
        if (base == 5 && mod == 0) {
            if (i + 4 > maxLen) return {};
            i += 4;
        }
    }

    if (mod == 0 && rm == 5 && !has67) {
        out.ripRelative = true;
        out.dispOffset = i;
        if (i + 4 > maxLen) return {};
        i += 4;
    } else if (mod == 1) {
        if (i + 1 > maxLen) return {};
        i += 1;
    } else if (mod == 2) {
        if (i + 4 > maxLen) return {};
        i += 4;
    }

    if (immAfter) {
        if (i + immAfter > maxLen) return {};
        i += immAfter;
    }

    (void)reg;
    (void)twoByte;
    return done(i);
}

bool RelocateInsn(uint8_t* dst, const uint8_t* src, const DecodedInsn& insn,
                  uintptr_t srcAddr, uintptr_t dstAddr) {
    std::memcpy(dst, src, insn.length);

    if (insn.ripRelative || insn.rel32Branch) {
        int32_t oldRel = *reinterpret_cast<const int32_t*>(src + insn.dispOffset);
        uintptr_t targetAbs = srcAddr + insn.length + static_cast<intptr_t>(oldRel);
        intptr_t newRel = static_cast<intptr_t>(targetAbs) -
                          static_cast<intptr_t>(dstAddr + insn.length);
        if (newRel < INT32_MIN || newRel > INT32_MAX) return false;
        *reinterpret_cast<int32_t*>(dst + insn.dispOffset) = static_cast<int32_t>(newRel);
    } else if (insn.shortBranch) {
        int8_t oldRel = static_cast<int8_t>(src[insn.dispOffset]);
        uintptr_t targetAbs = srcAddr + insn.length + oldRel;
        // Short branch must still land inside the relocated copy's reachable ±127
        // from the new location — usually these jump within the stolen region; reject otherwise.
        intptr_t newRel = static_cast<intptr_t>(targetAbs) -
                          static_cast<intptr_t>(dstAddr + insn.length);
        if (newRel < INT8_MIN || newRel > INT8_MAX) return false;
        dst[insn.dispOffset] = static_cast<uint8_t>(static_cast<int8_t>(newRel));
    }
    return true;
}

bool BuildRelocatedTrampoline(uint8_t* dst, const uint8_t* src, size_t stolen,
                              uintptr_t srcBase, uintptr_t dstBase) {
    size_t off = 0;
    while (off < stolen) {
        DecodedInsn insn = DecodeInsn64Clean(src + off, stolen - off);
        if (insn.length == 0 || off + insn.length > stolen) return false;
        if (!RelocateInsn(dst + off, src + off, insn, srcBase + off, dstBase + off)) {
            return false;
        }
        off += insn.length;
    }
    return off == stolen;
}

size_t StealPrologue(const uint8_t* code, size_t maxScan, size_t minBytes) {
    size_t off = 0;
    while (off < minBytes) {
        DecodedInsn insn = DecodeInsn64Clean(code + off, maxScan - off);
        if (insn.length == 0) return 0;
        off += insn.length;
        if (off > maxScan) return 0;
    }
    size_t check = 0;
    while (check < off) {
        DecodedInsn insn = DecodeInsn64Clean(code + check, off - check);
        if (insn.length == 0) return 0;
        if (insn.shortBranch) {
            int8_t rel = static_cast<int8_t>(code[check + insn.dispOffset]);
            intptr_t target = static_cast<intptr_t>(check + insn.length) + rel;
            if (target < 0 || static_cast<size_t>(target) > off) return 0;
        }
        check += insn.length;
    }
    return off;
}

// Follow incremental-linker / import JMP thunks to the real function body.
bool ResolveCodeTarget(MemoryManager& mm, void* entry, void** outReal) {
    void* cur = entry;
    for (int depth = 0; depth < 8; ++depth) {
        uint8_t b[16]{};
        if (!mm.Read(cur, b, sizeof(b))) return false;

        // jmp rel32
        if (b[0] == 0xE9) {
            int32_t rel = *reinterpret_cast<int32_t*>(b + 1);
            cur = static_cast<uint8_t*>(cur) + 5 + rel;
            continue;
        }
        // jmp rel8
        if (b[0] == 0xEB) {
            int8_t rel = static_cast<int8_t>(b[1]);
            cur = static_cast<uint8_t*>(cur) + 2 + rel;
            continue;
        }
        // jmp qword ptr [rip+0] ; dq abs  (FF 25 00 00 00 00 + imm64) — common for imports
        if (b[0] == 0xFF && b[1] == 0x25) {
            int32_t rel = *reinterpret_cast<int32_t*>(b + 2);
            void* slot = static_cast<uint8_t*>(cur) + 6 + rel;
            uint64_t abs = 0;
            if (!mm.Read(slot, &abs, sizeof(abs)) || abs == 0) return false;
            cur = reinterpret_cast<void*>(static_cast<uintptr_t>(abs));
            continue;
        }
        break;
    }
    *outReal = cur;
    return cur != nullptr;
}

} // namespace

bool MemoryManager::Hook(void* target, void* replacement, size_t size,
                         std::vector<uint8_t>& out_original_bytes, void** out_trampoline) {
    if (!target || !replacement || !out_trampoline) return false;

    *out_trampoline = nullptr;

    void* realTarget = nullptr;
    if (!ResolveCodeTarget(*this, target, &realTarget) || !realTarget) return false;

    constexpr size_t kMaxSteal = 64;
    uint8_t prologue[kMaxSteal]{};
    if (!Read(realTarget, prologue, kMaxSteal)) return false;

    size_t stolen = size;
    if (stolen == 0) {
        stolen = StealPrologue(prologue, kMaxSteal, kHookJumpSize);
        if (stolen < kHookJumpSize) return false;
    } else if (stolen < kHookJumpSize || stolen > kMaxSteal) {
        return false;
    } else {
        size_t off = 0;
        while (off < stolen) {
            DecodedInsn insn = DecodeInsn64Clean(prologue + off, stolen - off);
            if (insn.length == 0) return false;
            if (insn.shortBranch) {
                int8_t rel = static_cast<int8_t>(prologue[off + insn.dispOffset]);
                intptr_t branchTarget = static_cast<intptr_t>(off + insn.length) + rel;
                if (branchTarget < 0 || static_cast<size_t>(branchTarget) > stolen) return false;
            }
            off += insn.length;
        }
        if (off != stolen) return false;
    }

    out_original_bytes.assign(prologue, prologue + stolen);

    const size_t trampSize = stolen + kHookJumpSize;
    void* trampoline = Alloc(trampSize, Protection::ReadWrite);
    if (!trampoline) {
        out_original_bytes.clear();
        return false;
    }

    std::vector<uint8_t> trampBytes(trampSize, 0x90);
    if (!BuildRelocatedTrampoline(trampBytes.data(), prologue, stolen,
                                  reinterpret_cast<uintptr_t>(realTarget),
                                  reinterpret_cast<uintptr_t>(trampoline))) {
        Dealloc(trampoline);
        out_original_bytes.clear();
        return false;
    }

    AbsJmp back{};
    back.dest = reinterpret_cast<uint64_t>(static_cast<uint8_t*>(realTarget) + stolen);
    std::memcpy(trampBytes.data() + stolen, &back, sizeof(back));

    if (!Write(trampoline, trampBytes.data(), trampSize) ||
        !Protect(trampoline, trampSize, Protection::ExecuteRead)) {
        Dealloc(trampoline);
        out_original_bytes.clear();
        return false;
    }

    std::vector<uint8_t> patch(stolen, 0x90);
    AbsJmp jmp{};
    jmp.dest = reinterpret_cast<uint64_t>(replacement);
    std::memcpy(patch.data(), &jmp, sizeof(jmp));

    if (!ReplaceCode(realTarget, patch.data(), stolen)) {
        Dealloc(trampoline);
        out_original_bytes.clear();
        return false;
    }

    *out_trampoline = trampoline;
    return true;
}

bool MemoryManager::Unhook(void* target, const std::vector<uint8_t>& original_bytes, void* trampoline) {
    if (!target || original_bytes.empty()) return false;

    // Hook patches the resolved body; after hook the site starts with FF 25 (AbsJmp).
    // Walk thunks only while the current site is still a relative/indirect jmp chain.
    void* patchSite = target;
    for (int depth = 0; depth < 8; ++depth) {
        uint8_t b[16]{};
        if (!Read(patchSite, b, sizeof(b))) return false;
        if (b[0] == 0xFF && b[1] == 0x25) break; // our abs jmp or import abs jmp
        if (b[0] == 0xE9) {
            int32_t rel = *reinterpret_cast<int32_t*>(b + 1);
            patchSite = static_cast<uint8_t*>(patchSite) + 5 + rel;
            continue;
        }
        if (b[0] == 0xEB) {
            patchSite = static_cast<uint8_t*>(patchSite) + 2 + static_cast<int8_t>(b[1]);
            continue;
        }
        break;
    }

    if (!ReplaceCode(patchSite, original_bytes.data(), original_bytes.size())) {
        return false;
    }
    if (trampoline) {
        Dealloc(trampoline);
    }
    return true;
}

HANDLE MemoryManager::CreateThread(void* start, void* arg) {
    HANDLE hThread = nullptr;
    NTSTATUS status = Syscall(
        "NtCreateThreadEx",
        &hThread,
        reinterpret_cast<void*>(static_cast<uintptr_t>(THREAD_ALL_ACCESS)),
        nullptr,
        m_process,
        start,
        arg,
        nullptr, // CreateFlags = 0
        nullptr, // ZeroBits
        nullptr, // StackSize
        nullptr, // MaximumStackSize
        nullptr  // AttributeList
    );
    if (status != 0) return nullptr;
    return hThread;
}

bool MemoryManager::Wait(HANDLE handle, LARGE_INTEGER* timeout) {
    return Syscall("NtWaitForSingleObject", handle, nullptr, timeout) == 0;
}

bool MemoryManager::Close(HANDLE handle) {
    return Syscall("NtClose", handle) == 0;
}

bool MemoryManager::ThreadExitStatus(HANDLE hThread, NTSTATUS* exitStatus) {
    if (!hThread || !exitStatus) return false;
    ThreadBasicInfo tbi{};
    NTSTATUS status = Syscall(
        "NtQueryInformationThread",
        hThread,
        reinterpret_cast<void*>(static_cast<uintptr_t>(kThreadBasicInformation)),
        &tbi,
        reinterpret_cast<void*>(static_cast<uintptr_t>(sizeof(tbi))),
        nullptr);
    if (status != 0) return false;
    *exitStatus = tbi.ExitStatus;
    return true;
}

bool MemoryManager::RemoteCall(void* fn, ULONG_PTR* result,
                               ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4) {
    if (!fn || !result) return false;

    void* remoteResult = Alloc(sizeof(ULONG_PTR), Protection::ReadWrite);
    if (!remoteResult) return false;

    ULONG_PTR zero = 0;
    if (!Write(remoteResult, &zero, sizeof(zero))) {
        Dealloc(remoteResult);
        return false;
    }

    RemoteCallStub stub{};
    stub.rcx = a1;
    stub.rdx = a2;
    stub.r8 = a3;
    stub.r9 = a4;
    stub.fn = reinterpret_cast<uint64_t>(fn);
    stub.result = reinterpret_cast<uint64_t>(remoteResult);

    void* remoteStub = Alloc(sizeof(stub), Protection::ReadWrite);
    if (!remoteStub) {
        Dealloc(remoteResult);
        return false;
    }

    bool ok = false;
    do {
        if (!Write(remoteStub, &stub, sizeof(stub))) break;
        if (!Protect(remoteStub, sizeof(stub), Protection::ExecuteRead)) break;

        HANDLE hThread = CreateThread(remoteStub, nullptr);
        if (!hThread) break;

        ok = Wait(hThread);
        Close(hThread);
        if (!ok) break;

        ok = Read(remoteResult, result, sizeof(*result));
    } while (false);

    Dealloc(remoteStub);
    Dealloc(remoteResult);
    return ok;
}

bool MemoryManager::ReadRemoteStringW(void* remoteBuf, size_t byteLen, std::wstring& out) {
    if (!remoteBuf || byteLen == 0) {
        out.clear();
        return true;
    }
    if (byteLen > kMaxRemoteStringBytes) return false;
    // UNICODE_STRING lengths are even; ignore a trailing odd byte
    byteLen &= ~static_cast<size_t>(1);
    size_t chars = byteLen / sizeof(wchar_t);
    std::vector<wchar_t> buf(chars + 1, L'\0');
    if (!Read(remoteBuf, buf.data(), byteLen)) return false;
    out.assign(buf.data(), chars);
    // Trim at embedded NUL if present
    size_t nul = out.find(L'\0');
    if (nul != std::wstring::npos) out.resize(nul);
    return true;
}

void* MemoryManager::GetRemoteModule(const wchar_t* moduleName) {
    if (!moduleName) return nullptr;
    ProcessBasicInfo pbi{};
    NTSTATUS status = Syscall(
        "NtQueryInformationProcess",
        m_process,
        reinterpret_cast<void*>(static_cast<uintptr_t>(kProcessBasicInformation)),
        &pbi,
        reinterpret_cast<void*>(static_cast<uintptr_t>(sizeof(pbi))),
        nullptr);
    if (status != 0 || !pbi.PebBaseAddress) return nullptr;

    // PEB.Ldr at +0x18 on x64
    void* ldr = nullptr;
    if (!Read(reinterpret_cast<uint8_t*>(pbi.PebBaseAddress) + 0x18, &ldr, sizeof(ldr)) || !ldr) {
        return nullptr;
    }

    // PEB_LDR_DATA.InLoadOrderModuleList at +0x10
    LIST_ENTRY head{};
    if (!Read(reinterpret_cast<uint8_t*>(ldr) + 0x10, &head, sizeof(head))) return nullptr;

    const std::wstring want = ToLower(moduleName);
    void* current = head.Flink;
    void* listHead = reinterpret_cast<uint8_t*>(ldr) + 0x10;

    for (int guard = 0; current && current != listHead && guard < 512; ++guard) {
        // LDR_DATA_TABLE_ENTRY: DllBase +0x30, BaseDllName +0x58
        void* dllBase = nullptr;
        if (!Read(reinterpret_cast<uint8_t*>(current) + 0x30, &dllBase, sizeof(dllBase))) break;

        UNICODE_STRING baseName{};
        if (!Read(reinterpret_cast<uint8_t*>(current) + 0x58, &baseName, sizeof(baseName))) break;

        std::wstring name;
        if (baseName.Buffer && baseName.Length) {
            if (baseName.Length > kMaxRemoteStringBytes) break;
            if (!ReadRemoteStringW(baseName.Buffer, baseName.Length, name)) break;
        }

        if (ToLower(name) == want) {
            return dllBase;
        }

        LIST_ENTRY links{};
        if (!Read(current, &links, sizeof(links))) break;
        current = links.Flink;
    }

    return nullptr;
}

Result<void> MemoryManager::UnlinkRemoteListEntry(void* linksAddr, const char* context) {
    if (!linksAddr)
        return Result<void>::Err(MakeError("null LIST_ENTRY address", context));

    LIST_ENTRY links{};
    if (!Read(linksAddr, &links, sizeof(links)))
        return Result<void>::Err(MakeError("failed to read LIST_ENTRY", context));

    if (!links.Flink || !links.Blink)
        return Result<void>::Err(MakeError("LIST_ENTRY has null Flink/Blink", context));

    // Already unlinked (points to self)
    if (links.Flink == linksAddr && links.Blink == linksAddr)
        return Result<void>::Ok();

    // blink->Flink = flink
    if (!Write(links.Blink, &links.Flink, sizeof(links.Flink)))
        return Result<void>::Err(MakeError("failed to patch Blink->Flink", context));

    // flink->Blink = blink  (Blink is the second pointer in LIST_ENTRY)
    if (!Write(reinterpret_cast<uint8_t*>(links.Flink) + sizeof(PVOID),
               &links.Blink, sizeof(links.Blink)))
        return Result<void>::Err(MakeError("failed to patch Flink->Blink", context));

    // Orphan: self-referential links so a second hide is a no-op
    LIST_ENTRY orphan{};
    orphan.Flink = static_cast<LIST_ENTRY*>(linksAddr);
    orphan.Blink = static_cast<LIST_ENTRY*>(linksAddr);
    if (!Write(linksAddr, &orphan, sizeof(orphan)))
        return Result<void>::Err(MakeError("failed to orphan LIST_ENTRY", context));

    return Result<void>::Ok();
}

Result<void> MemoryManager::HideModuleEx(const wchar_t* moduleName) {
    constexpr const char* kCtx = "MemoryManager::HideModule";

    if (!moduleName || !moduleName[0])
        return Result<void>::Err(MakeError("moduleName is empty", kCtx));

    std::wstring want = ToLower(moduleName);
    if (want.size() < 4 || want.compare(want.size() - 4, 4, L".dll") != 0)
        want += L".dll";
    if (want == L"ntdll.dll")
        return Result<void>::Err(MakeError("refusing to hide ntdll.dll", kCtx));

    ProcessBasicInfo pbi{};
    NTSTATUS status = Syscall(
        "NtQueryInformationProcess",
        m_process,
        reinterpret_cast<void*>(static_cast<uintptr_t>(kProcessBasicInformation)),
        &pbi,
        reinterpret_cast<void*>(static_cast<uintptr_t>(sizeof(pbi))),
        nullptr);
    if (status != 0 || !pbi.PebBaseAddress) {
        return Result<void>::Err(
            MakeError(status != 0 ? status : static_cast<NTSTATUS>(0),
                      "NtQueryInformationProcess / PEB failed", kCtx));
    }

    // PEB.ImageBaseAddress +0x10 — refuse hiding the main executable
    void* imageBase = nullptr;
    if (!Read(reinterpret_cast<uint8_t*>(pbi.PebBaseAddress) + 0x10, &imageBase, sizeof(imageBase)))
        return Result<void>::Err(MakeError("failed to read PEB.ImageBaseAddress", kCtx));

    void* ldr = nullptr;
    if (!Read(reinterpret_cast<uint8_t*>(pbi.PebBaseAddress) + 0x18, &ldr, sizeof(ldr)) || !ldr)
        return Result<void>::Err(MakeError("failed to read PEB.Ldr", kCtx));

    LIST_ENTRY head{};
    void* listHead = reinterpret_cast<uint8_t*>(ldr) + 0x10;
    if (!Read(listHead, &head, sizeof(head)))
        return Result<void>::Err(MakeError("failed to read InLoadOrderModuleList", kCtx));

    void* entry = nullptr; // LDR_DATA_TABLE_ENTRY* (== &InLoadOrderLinks)
    void* current = head.Flink;
    for (int guard = 0; current && current != listHead && guard < 512; ++guard) {
        void* dllBase = nullptr;
        if (!Read(reinterpret_cast<uint8_t*>(current) + 0x30, &dllBase, sizeof(dllBase)))
            return Result<void>::Err(MakeError("failed to read DllBase", kCtx));

        UNICODE_STRING baseName{};
        if (!Read(reinterpret_cast<uint8_t*>(current) + 0x58, &baseName, sizeof(baseName)))
            return Result<void>::Err(MakeError("failed to read BaseDllName", kCtx));

        std::wstring name;
        if (baseName.Buffer && baseName.Length) {
            if (baseName.Length > kMaxRemoteStringBytes)
                return Result<void>::Err(MakeError("BaseDllName too large", kCtx));
            if (!ReadRemoteStringW(baseName.Buffer, baseName.Length, name))
                return Result<void>::Err(MakeError("failed to read BaseDllName string", kCtx));
        }

        if (ToLower(name) == want) {
            if (dllBase && imageBase && dllBase == imageBase)
                return Result<void>::Err(MakeError("refusing to hide process image", kCtx));
            entry = current;
            break;
        }

        LIST_ENTRY links{};
        if (!Read(current, &links, sizeof(links)))
            return Result<void>::Err(MakeError("failed to walk InLoadOrder list", kCtx));
        current = links.Flink;
    }

    if (!entry)
        return Result<void>::Err(MakeError("module not found in PEB LDR lists", kCtx));

    // LDR_DATA_TABLE_ENTRY list offsets (x64)
    constexpr size_t kInLoadOrderLinks           = 0x00;
    constexpr size_t kInMemoryOrderLinks         = 0x10;
    constexpr size_t kInInitializationOrderLinks = 0x20;

    auto unlink = [&](size_t off) -> Result<void> {
        return UnlinkRemoteListEntry(reinterpret_cast<uint8_t*>(entry) + off, kCtx);
    };

    if (auto r = unlink(kInLoadOrderLinks); !r) return r;
    if (auto r = unlink(kInMemoryOrderLinks); !r) return r;
    if (auto r = unlink(kInInitializationOrderLinks); !r) return r;

    char narrow[260]{};
    WideCharToMultiByte(CP_UTF8, 0, want.c_str(), -1, narrow, sizeof(narrow) - 1, nullptr, nullptr);
    Logger::Instance().info(std::string("HideModule unlinked ") + narrow);
    return Result<void>::Ok();
}

bool MemoryManager::HideModule(const wchar_t* moduleName) {
    auto r = HideModuleEx(moduleName);
    if (!r) {
        Logger::Instance().warn(r.error().toString());
        return false;
    }
    return true;
}

namespace {

bool FindTextSectionInFile(const std::vector<uint8_t>& file, DWORD& outRva, DWORD& outRaw,
                           DWORD& outSize) {
    if (file.size() < sizeof(IMAGE_DOS_HEADER)) return false;
    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(file.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || !ValidPeOffset(dos->e_lfanew)) return false;
    if (static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS64) > file.size()) return false;

    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(file.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }

    const size_t secOff = static_cast<size_t>(dos->e_lfanew) +
                          offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
                          nt->FileHeader.SizeOfOptionalHeader;
    if (secOff + static_cast<size_t>(nt->FileHeader.NumberOfSections) * sizeof(IMAGE_SECTION_HEADER) >
        file.size()) {
        return false;
    }

    auto* sec = reinterpret_cast<const IMAGE_SECTION_HEADER*>(file.data() + secOff);
    const IMAGE_SECTION_HEADER* chosen = nullptr;
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        char name[9]{};
        std::memcpy(name, sec[i].Name, 8);
        if (std::strncmp(name, ".text", 5) == 0) {
            chosen = &sec[i];
            break;
        }
        if (!chosen && (sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE)) {
            chosen = &sec[i];
        }
    }
    if (!chosen) return false;

    outRva = chosen->VirtualAddress;
    outRaw = chosen->PointerToRawData;
    const DWORD virt = chosen->Misc.VirtualSize ? chosen->Misc.VirtualSize : chosen->SizeOfRawData;
    const DWORD rawSz = chosen->SizeOfRawData;
    outSize = (std::min)(virt, rawSz);
    if (outSize == 0) return false;
    if (static_cast<size_t>(outRaw) + outSize > file.size()) return false;
    return true;
}

} // namespace

Result<void> MemoryManager::UnhookNtdllEx() {
    constexpr const char* kCtx = "MemoryManager::UnhookNtdll";

    wchar_t sysDir[MAX_PATH]{};
    UINT n = GetSystemDirectoryW(sysDir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH)
        return Result<void>::Err(MakeError("GetSystemDirectoryW failed", kCtx));

    std::wstring path = sysDir;
    if (!path.empty() && path.back() != L'\\') path += L'\\';
    path += L"ntdll.dll";

    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file.is_open())
        return Result<void>::Err(MakeError("failed to open System32\\ntdll.dll", kCtx));

    const std::streamsize fileSize = file.tellg();
    if (fileSize <= 0)
        return Result<void>::Err(MakeError("ntdll.dll is empty", kCtx));
    file.seekg(0, std::ios::beg);

    std::vector<uint8_t> disk(static_cast<size_t>(fileSize));
    if (!file.read(reinterpret_cast<char*>(disk.data()), fileSize))
        return Result<void>::Err(MakeError("failed to read ntdll.dll", kCtx));

    DWORD textRva = 0, textRaw = 0, textSize = 0;
    if (!FindTextSectionInFile(disk, textRva, textRaw, textSize))
        return Result<void>::Err(MakeError("failed to locate ntdll .text on disk", kCtx));

    void* remoteNtdll = GetRemoteModule(L"ntdll.dll");
    if (!remoteNtdll)
        return Result<void>::Err(MakeError("ntdll.dll not found in target PEB", kCtx));

    void* remoteText = static_cast<uint8_t*>(remoteNtdll) + textRva;
    std::vector<uint8_t> mem(textSize);
    if (!Read(remoteText, mem.data(), textSize))
        return Result<void>::Err(MakeError("failed to read in-memory ntdll .text", kCtx));

    const uint8_t* clean = disk.data() + textRaw;
    if (std::memcmp(mem.data(), clean, textSize) == 0) {
        Logger::Instance().debug("UnhookNtdll: .text already clean");
        return Result<void>::Ok();
    }

    size_t patched = 0;
    for (size_t i = 0; i < textSize; ++i) {
        if (mem[i] != clean[i]) ++patched;
    }

    uint32_t oldProt = 0;
    auto pr = ProtectRawEx(remoteText, textSize, PAGE_EXECUTE_READWRITE, &oldProt);
    if (!pr)
        return Result<void>::Err(MakeError(pr.error().status,
                                           "failed to make ntdll .text writable", kCtx));

    auto wr = WriteEx(remoteText, clean, textSize);
    ProtectRawEx(remoteText, textSize, oldProt, nullptr);
    if (!wr)
        return Result<void>::Err(MakeError(wr.error().status,
                                           "failed to write clean ntdll .text", kCtx));

    // Refresh local syscall state when operating on this process
    if (GetProcessId(m_process) == GetCurrentProcessId()) {
        m_ssn_cache.clear();
        m_ntdll_base = remoteNtdll;
        m_syscall_gadget = FindGadget();
        if (!m_syscall_gadget)
            return Result<void>::Err(MakeError("syscall gadget missing after unhook", kCtx));
    }

    Logger::Instance().info("UnhookNtdll restored " + std::to_string(patched) +
                            " hooked byte(s) in .text");
    return Result<void>::Ok();
}

bool MemoryManager::UnhookNtdll() {
    auto r = UnhookNtdllEx();
    if (!r) {
        Logger::Instance().warn(r.error().toString());
        return false;
    }
    return true;
}

bool MemoryManager::ReadRemoteNtHeaders(void* moduleBase, IMAGE_NT_HEADERS64& nt) {
    IMAGE_DOS_HEADER dos{};
    if (!Read(moduleBase, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (!ValidPeOffset(dos.e_lfanew)) return false;
    if (!Read(reinterpret_cast<uint8_t*>(moduleBase) + dos.e_lfanew, &nt, sizeof(nt))) return false;
    return nt.Signature == IMAGE_NT_SIGNATURE &&
           nt.OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC;
}

void* MemoryManager::ResolveForwardedExport(const char* forward, int depth) {
    if (!forward || depth > kMaxExportForwardDepth) return nullptr;

    char buf[256]{};
    strncpy_s(buf, forward, _TRUNCATE);
    char* sep = strchr(buf, '.');
    if (!sep) return nullptr;
    *sep = '\0';
    const char* fwdName = sep + 1;

    std::wstring mod = ToLower(std::wstring(buf, buf + strlen(buf)));
    EnsureDllExt(mod);

    void* fwdBase = LoadRemoteModule(mod.c_str());
    if (!fwdBase) return nullptr;

    if (fwdName[0] == '#') {
        return GetRemoteExportByOrdinal(fwdBase, static_cast<WORD>(atoi(fwdName + 1)), depth + 1);
    }
    return GetRemoteExportByName(fwdBase, fwdName, depth + 1);
}

void* MemoryManager::GetRemoteExport(void* moduleBase, const char* exportName) {
    return GetRemoteExportByName(moduleBase, exportName, 0);
}

void* MemoryManager::GetRemoteExportByName(void* moduleBase, const char* exportName, int depth) {
    if (!moduleBase || !exportName || depth > kMaxExportForwardDepth) return nullptr;

    IMAGE_NT_HEADERS64 nt{};
    if (!ReadRemoteNtHeaders(moduleBase, nt)) return nullptr;

    const auto& expDir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!expDir.VirtualAddress || !expDir.Size) return nullptr;

    IMAGE_EXPORT_DIRECTORY exports{};
    if (!Read(reinterpret_cast<uint8_t*>(moduleBase) + expDir.VirtualAddress, &exports, sizeof(exports))) {
        return nullptr;
    }

    if (exports.NumberOfNames > kMaxExportEntries || exports.NumberOfFunctions > kMaxExportEntries) {
        return nullptr;
    }

    std::vector<DWORD> names(exports.NumberOfNames);
    std::vector<WORD> ordinals(exports.NumberOfNames);
    std::vector<DWORD> functions(exports.NumberOfFunctions);

    if (exports.NumberOfNames) {
        if (!Read(reinterpret_cast<uint8_t*>(moduleBase) + exports.AddressOfNames,
                  names.data(), names.size() * sizeof(DWORD))) return nullptr;
        if (!Read(reinterpret_cast<uint8_t*>(moduleBase) + exports.AddressOfNameOrdinals,
                  ordinals.data(), ordinals.size() * sizeof(WORD))) return nullptr;
    }
    if (exports.NumberOfFunctions) {
        if (!Read(reinterpret_cast<uint8_t*>(moduleBase) + exports.AddressOfFunctions,
                  functions.data(), functions.size() * sizeof(DWORD))) return nullptr;
    }

    DWORD funcRva = 0;
    for (DWORD i = 0; i < exports.NumberOfNames; ++i) {
        char nameBuf[256]{};
        if (!Read(reinterpret_cast<uint8_t*>(moduleBase) + names[i], nameBuf, sizeof(nameBuf) - 1)) {
            continue;
        }
        if (strcmp(nameBuf, exportName) == 0) {
            WORD ord = ordinals[i];
            if (ord >= exports.NumberOfFunctions) return nullptr;
            funcRva = functions[ord];
            break;
        }
    }
    if (!funcRva) return nullptr;

    if (funcRva >= expDir.VirtualAddress && funcRva < expDir.VirtualAddress + expDir.Size) {
        char forward[256]{};
        if (!Read(reinterpret_cast<uint8_t*>(moduleBase) + funcRva, forward, sizeof(forward) - 1)) {
            return nullptr;
        }
        return ResolveForwardedExport(forward, depth);
    }

    return reinterpret_cast<uint8_t*>(moduleBase) + funcRva;
}

void* MemoryManager::LoadRemoteModule(const wchar_t* moduleName) {
    if (!moduleName || !*moduleName) return nullptr;

    void* existing = GetRemoteModule(moduleName);
    if (existing) return existing;

    void* ntdll = GetRemoteModule(L"ntdll.dll");
    if (!ntdll) return nullptr;

    void* pLdrLoadDll = GetRemoteExport(ntdll, "LdrLoadDll");
    if (!pLdrLoadDll) return nullptr;

    size_t chars = wcslen(moduleName);
    if (chars == 0 || chars > 0x7FFE) return nullptr; // USHORT Length limit
    size_t bytes = (chars + 1) * sizeof(wchar_t);

    void* remoteName = Alloc(bytes, Protection::ReadWrite);
    if (!remoteName) return nullptr;
    if (!Write(remoteName, moduleName, bytes)) {
        Dealloc(remoteName);
        return nullptr;
    }

    UNICODE_STRING us{};
    us.Buffer = static_cast<PWSTR>(remoteName);
    us.Length = static_cast<USHORT>(chars * sizeof(wchar_t));
    us.MaximumLength = static_cast<USHORT>(bytes);

    void* remoteUs = Alloc(sizeof(UNICODE_STRING), Protection::ReadWrite);
    void* remoteBase = Alloc(sizeof(void*), Protection::ReadWrite);
    if (!remoteUs || !remoteBase) {
        if (remoteUs) Dealloc(remoteUs);
        if (remoteBase) Dealloc(remoteBase);
        Dealloc(remoteName);
        return nullptr;
    }

    void* zero = nullptr;
    if (!Write(remoteUs, &us, sizeof(us)) || !Write(remoteBase, &zero, sizeof(zero))) {
        Dealloc(remoteUs);
        Dealloc(remoteBase);
        Dealloc(remoteName);
        return nullptr;
    }

    // LdrLoadDll(NULL, NULL, &DllName, &BaseAddress)
    ULONG_PTR status = 0;
    bool ok = RemoteCall(pLdrLoadDll, &status,
                         0, 0,
                         reinterpret_cast<ULONG_PTR>(remoteUs),
                         reinterpret_cast<ULONG_PTR>(remoteBase));

    void* base = nullptr;
    if (ok && status == 0) {
        Read(remoteBase, &base, sizeof(base));
    }

    Dealloc(remoteUs);
    Dealloc(remoteBase);
    Dealloc(remoteName);
    return base;
}

void* MemoryManager::GetRemoteExport(void* moduleBase, WORD ordinal) {
    return GetRemoteExportByOrdinal(moduleBase, ordinal, 0);
}

void* MemoryManager::GetRemoteExportByOrdinal(void* moduleBase, WORD ordinal, int depth) {
    if (!moduleBase || depth > kMaxExportForwardDepth) return nullptr;

    IMAGE_NT_HEADERS64 nt{};
    if (!ReadRemoteNtHeaders(moduleBase, nt)) return nullptr;

    const auto& expDir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!expDir.VirtualAddress || !expDir.Size) return nullptr;

    IMAGE_EXPORT_DIRECTORY exports{};
    if (!Read(reinterpret_cast<uint8_t*>(moduleBase) + expDir.VirtualAddress, &exports, sizeof(exports))) {
        return nullptr;
    }

    if (exports.NumberOfFunctions > kMaxExportEntries) return nullptr;
    if (ordinal < exports.Base) return nullptr;

    DWORD idx = static_cast<DWORD>(ordinal) - exports.Base;
    if (idx >= exports.NumberOfFunctions) return nullptr;

    DWORD funcRva = 0;
    if (!Read(reinterpret_cast<uint8_t*>(moduleBase) + exports.AddressOfFunctions + idx * sizeof(DWORD),
              &funcRva, sizeof(funcRva)) || !funcRva) {
        return nullptr;
    }

    if (funcRva >= expDir.VirtualAddress && funcRva < expDir.VirtualAddress + expDir.Size) {
        char forward[256]{};
        if (!Read(reinterpret_cast<uint8_t*>(moduleBase) + funcRva, forward, sizeof(forward) - 1)) {
            return nullptr;
        }
        return ResolveForwardedExport(forward, depth);
    }

    return reinterpret_cast<uint8_t*>(moduleBase) + funcRva;
}

MemoryManager::Pattern MemoryManager::ParsePattern(const std::string& pattern) {
    Pattern p;
    std::stringstream ss(pattern);
    std::string byte_str;
    while (ss >> byte_str) {
        if (byte_str == "?" || byte_str == "??") {
            p.bytes.push_back(0);
            p.mask.push_back(false);
        } else {
            try {
                size_t consumed = 0;
                unsigned long value = std::stoul(byte_str, &consumed, 16);
                if (consumed != byte_str.size() || value > 0xFF) {
                    p.bytes.clear();
                    p.mask.clear();
                    return p;
                }
                p.bytes.push_back(static_cast<uint8_t>(value));
                p.mask.push_back(true);
            } catch (const std::exception&) {
                p.bytes.clear();
                p.mask.clear();
                return p;
            }
        }
    }
    return p;
}

uintptr_t MemoryManager::FindPattern(uintptr_t start, size_t size, const std::string& pattern_str) {
    if (size == 0 || size > kMaxPatternScanBytes) return 0;

    Pattern pattern = ParsePattern(pattern_str);
    if (pattern.bytes.empty() || size < pattern.bytes.size()) return 0;

    // Scan in 16 MiB chunks with an overlap of pattern.size()-1 bytes so a
    // pattern straddling a chunk boundary is still found.
    constexpr size_t kChunk = 16 * 1024 * 1024;
    const size_t overlap = pattern.bytes.size() - 1;
    size_t searchedUpTo = 0; // first absolute offset not yet fully searched
    for (size_t baseOff = 0; baseOff < size; baseOff += kChunk) {
        size_t chunkStart = baseOff > overlap ? baseOff - overlap : 0;
        size_t chunkEnd = (std::min)(size, baseOff + kChunk);
        std::vector<uint8_t> buffer(chunkEnd - chunkStart);
        if (!Read(reinterpret_cast<void*>(start + chunkStart), buffer.data(), buffer.size()))
            return 0;
        for (size_t i = 0; i + pattern.bytes.size() <= buffer.size(); ++i) {
            size_t absOff = chunkStart + i;
            if (absOff < searchedUpTo) continue; // already searched last chunk
            bool found = true;
            for (size_t j = 0; j < pattern.bytes.size(); ++j) {
                if (pattern.mask[j] && buffer[i + j] != pattern.bytes[j]) {
                    found = false;
                    break;
                }
            }
            if (found) return start + absOff;
        }
        searchedUpTo = chunkEnd >= pattern.bytes.size()
                           ? chunkEnd - pattern.bytes.size() + 1
                           : 0;
    }
    return 0;
}

uintptr_t MemoryManager::FindPatternInModule(const wchar_t* moduleName, const std::string& pattern) {
    if (!moduleName || !*moduleName) return 0;
    void* base = GetRemoteModule(moduleName);
    if (!base) return 0;

    IMAGE_NT_HEADERS64 nt{};
    if (!ReadRemoteNtHeaders(base, nt)) return 0;

    size_t imageSize = nt.OptionalHeader.SizeOfImage;
    if (imageSize == 0) return 0;
    return FindPattern(reinterpret_cast<uintptr_t>(base), imageSize, pattern);
}

} // namespace qmem
