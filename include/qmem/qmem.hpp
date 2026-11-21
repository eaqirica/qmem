#pragma once

#include <windows.h>
#include <winternl.h>
#include <cstdint>
#include <vector>
#include <string>
#include <unordered_map>

namespace qmem {

enum class Protection : uint32_t {
    NoAccess = 0x01,
    ReadOnly = 0x02,
    ReadWrite = 0x04,
    Execute = 0x10,
    ExecuteRead = 0x20,
    ExecuteReadWrite = 0x40
};

// Absolute x64 JMP size used by Hook (jmp [rip+0]; dq dest)
constexpr size_t kHookJumpSize = 14;

class MemoryManager {
public:
    explicit MemoryManager(HANDLE process = GetCurrentProcess());
    ~MemoryManager() = default;

    MemoryManager(const MemoryManager&) = delete;
    MemoryManager& operator=(const MemoryManager&) = delete;

    HANDLE Process() const { return m_process; }

    void* Alloc(size_t size, Protection protection = Protection::ReadWrite, void* preferred = nullptr);
    void Dealloc(void* address, size_t size = 0);
    bool Read(void* source, void* destination, size_t size);
    bool Write(void* destination, const void* source, size_t size);
    bool Protect(void* address, size_t size, Protection protection, uint32_t* out_old_protection = nullptr);

    bool ReplaceCode(void* target, const void* code, size_t size);

    // Inline hook: JMP to replacement. size >= kHookJumpSize, instruction-aligned.
    // out_trampoline: stolen bytes + JMP back to target+size (call original through it).
    // Stolen bytes must not contain unrelocated RIP-relative / relative control flow.
    bool Hook(void* target, void* replacement, size_t size,
              std::vector<uint8_t>& out_original_bytes, void** out_trampoline);

    // Restore original bytes; frees trampoline if non-null.
    bool Unhook(void* target, const std::vector<uint8_t>& original_bytes, void* trampoline = nullptr);

    // Call remote fn(a1..a4); full 64-bit return via remote buffer
    bool RemoteCall(void* fn, ULONG_PTR* result,
                    ULONG_PTR a1 = 0, ULONG_PTR a2 = 0,
                    ULONG_PTR a3 = 0, ULONG_PTR a4 = 0);

    HANDLE CreateThread(void* start, void* arg = nullptr);
    bool Wait(HANDLE handle, LARGE_INTEGER* timeout = nullptr);
    bool Close(HANDLE handle);
    bool ThreadExitStatus(HANDLE hThread, NTSTATUS* exitStatus);

    void* GetRemoteModule(const wchar_t* moduleName);
    void* GetRemoteExport(void* moduleBase, const char* exportName);
    void* GetRemoteExport(void* moduleBase, WORD ordinal);

    // LdrLoadDll in the target (ntdll); returns existing base if already loaded
    void* LoadRemoteModule(const wchar_t* moduleName);

    uintptr_t FindPattern(uintptr_t start, size_t size, const std::string& pattern);

    NTSTATUS Syscall(const char* name,
                     void* a1 = nullptr, void* a2 = nullptr, void* a3 = nullptr, void* a4 = nullptr,
                     void* a5 = nullptr, void* a6 = nullptr, void* a7 = nullptr, void* a8 = nullptr,
                     void* a9 = nullptr, void* a10 = nullptr, void* a11 = nullptr);

private:
    HANDLE m_process;
    void* m_ntdll_base;
    void* m_syscall_gadget;
    std::unordered_map<std::string, uint32_t> m_ssn_cache;

    uint32_t GetSsn(const std::string& function_name);
    void* FindGadget();

    bool ProtectRaw(void* address, size_t size, uint32_t protection, uint32_t* out_old_protection = nullptr);
    bool ReadRemoteNtHeaders(void* moduleBase, IMAGE_NT_HEADERS64& nt);
    void* ResolveForwardedExport(const char* forward, int depth);

    void* GetRemoteExportByName(void* moduleBase, const char* exportName, int depth);
    void* GetRemoteExportByOrdinal(void* moduleBase, WORD ordinal, int depth);

    struct Pattern {
        std::vector<uint8_t> bytes;
        std::vector<bool> mask;
    };
    Pattern ParsePattern(const std::string& pattern);

    bool ReadRemoteStringW(void* remoteBuf, size_t byteLen, std::wstring& out);
};

} // namespace qmem
