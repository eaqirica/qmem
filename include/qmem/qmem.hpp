#pragma once

#include <windows.h>
#include <winternl.h>
#include <cstdint>
#include <mutex>
#include <vector>
#include <string>
#include <unordered_map>
#include "result.hpp"
#include "logger.hpp"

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

    /**
     * @brief Allocate virtual memory in the target process (structured errors).
     * @param size          Region size in bytes.
     * @param protection    Page protection (qmem::Protection).
     * @param preferred     Preferred base; on failure falls back to any address.
     * @return Result holding the base pointer, or Error with NTSTATUS.
     */
    Result<void*> AllocEx(size_t size, Protection protection = Protection::ReadWrite,
                          void* preferred = nullptr);

    /**
     * @brief Free a region previously allocated with Alloc / AllocEx.
     * @param address Base address to release.
     * @param size    Unused (MEM_RELEASE); kept for API symmetry.
     * @return Result<void> with NTSTATUS on failure.
     */
    Result<void> DeallocEx(void* address, size_t size = 0);

    /**
     * @brief Read @p size bytes from @p source into @p destination.
     * @return Result<void>; Error if NTSTATUS failed or short read.
     */
    Result<void> ReadEx(void* source, void* destination, size_t size);

    /**
     * @brief Write @p size bytes from @p source into @p destination.
     * @return Result<void>; Error if NTSTATUS failed or short write.
     */
    Result<void> WriteEx(void* destination, const void* source, size_t size);

    /**
     * @brief Change page protection on [@p address, @p address+@p size).
     * @param out_old_protection Optional; receives previous protection on success.
     * @return Result<void> with NTSTATUS on failure.
     */
    Result<void> ProtectEx(void* address, size_t size, Protection protection,
                           uint32_t* out_old_protection = nullptr);

    bool ReplaceCode(void* target, const void* code, size_t size);

    // Inline hook: absolute JMP to replacement.
    // size == 0: auto-steal instructions via LDE until >= kHookJumpSize.
    // size  > 0: caller-specified byte count (must be instruction-aligned).
    // Trampoline relocates RIP-relative and near relative call/jmp immediates.
    bool Hook(void* target, void* replacement, size_t size,
              std::vector<uint8_t>& out_original_bytes, void** out_trampoline);

    bool Unhook(void* target, const std::vector<uint8_t>& original_bytes, void* trampoline = nullptr);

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

    void* LoadRemoteModule(const wchar_t* moduleName);

    /**
     * @brief Unlink a loaded module from the three PEB LDR lists (stealth hide).
     *
     * @details Removes the matching LDR_DATA_TABLE_ENTRY from InLoadOrder,
     *          InMemoryOrder, and InInitializationOrder. The image remains mapped;
     *          GetModuleHandle may still succeed. Refuses ntdll.dll and the main image.
     *
     * @param moduleName Base DLL name (e.g. L"winhttp.dll"), case-insensitive.
     * @return true on success.
     */
    bool HideModule(const wchar_t* moduleName);

    /**
     * @brief Structured-error variant of HideModule.
     * @return Result<void> with NTSTATUS / context on failure.
     */
    Result<void> HideModuleEx(const wchar_t* moduleName);

    /**
     * @brief Restore ntdll.dll .text in the target process from the on-disk image.
     *
     * @details Maps System32\\ntdll.dll, compares the in-memory .text section to the
     *          clean file, and overwrites hooked bytes via syscalls (Protect/Write).
     *          Refreshes the local SSN cache and syscall gadget when targeting self.
     * @return true on success (including when already clean).
     */
    bool UnhookNtdll();

    /**
     * @brief Structured-error variant of UnhookNtdll.
     */
    Result<void> UnhookNtdllEx();

    uintptr_t FindPattern(uintptr_t start, size_t size, const std::string& pattern);
    // Scan SizeOfImage of a loaded remote module (e.g. L"game.dll")
    uintptr_t FindPatternInModule(const wchar_t* moduleName, const std::string& pattern);

    NTSTATUS Syscall(const char* name,
                     void* a1 = nullptr, void* a2 = nullptr, void* a3 = nullptr, void* a4 = nullptr,
                     void* a5 = nullptr, void* a6 = nullptr, void* a7 = nullptr, void* a8 = nullptr,
                     void* a9 = nullptr, void* a10 = nullptr, void* a11 = nullptr);

private:
    HANDLE m_process;
    void* m_ntdll_base;
    void* m_syscall_gadget;
    std::unordered_map<std::string, uint32_t> m_ssn_cache;
    mutable std::mutex m_ssn_mutex;

    uint32_t GetSsn(const std::string& function_name);
    void* FindGadget();

    bool ProtectRaw(void* address, size_t size, uint32_t protection, uint32_t* out_old_protection = nullptr);
    Result<void> ProtectRawEx(void* address, size_t size, uint32_t protection,
                              uint32_t* out_old_protection = nullptr);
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

    /** @brief Unlink one LIST_ENTRY at @p linksAddr from its doubly-linked list. */
    Result<void> UnlinkRemoteListEntry(void* linksAddr, const char* context);
};

} // namespace qmem
