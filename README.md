# qmem

High-performance, low-level Windows x64 memory manipulation and stealth injection library.

**Stack:** C++17 · MSVC · CMake · MASM (x64)

## Features

### Infrastructure
- **`Result<T>` / `Error`** — structured errors (`NTSTATUS` + message + context), C++17 `expected`-style
- **`Logger`** — thread-safe singleton (`DEBUG` / `INFO` / `WARN` / `ERROR`), console + file sinks

### MemoryManager
- Indirect syscalls with dynamic SSN resolution
- Alloc / Read / Write / Protect (+ `*Ex` Result variants)
- Pattern scanning (`FindPattern`, `FindPatternInModule`)
- Remote module / export resolution, `LoadRemoteModule`, `RemoteCall`
- Inline hooks with trampolines (`Hook` / `Unhook`)
- **`HideModule`** — unlink from PEB LDR lists (InLoadOrder / InMemoryOrder / InInitializationOrder)
- **`UnhookNtdll`** — restore `.text` from disk `System32\ntdll.dll` via syscalls

### Injector
- LoadLibrary, Manual Map, Module Stomping
- Thread Hijacking (optional stack spoof), APC injection
- Process Hollowing / Doppelgänging
- **`SpoofStack`** — fake return frames from a legitimate module (e.g. `kernel32.dll`)
- **`ExecuteShellcode`** — Alloc → Write → Protect → Thread → Wait → Cleanup
- **`InjectReflective` / `InjectReflectiveMemory`** — map without PEB registration; headers erased

## Build

```bash
cmake -S . -B build
cmake --build build --config Release
ctest --test-dir build -C Release
```

Requires Visual Studio 2022 Build Tools (x64) with MASM.

## Quick start

```cpp
#include <qmem/qmem.hpp>
#include <qmem/injector.hpp>

qmem::Logger::Instance().setLevel(qmem::LogLevel::Info);

qmem::MemoryManager mm; // current process; or pass a remote HANDLE

auto mem = mm.AllocEx(0x1000, qmem::Protection::ReadWrite);
if (!mem) {
    qmem::Logger::Instance().error(mem.error());
    return;
}

mm.UnhookNtdll();
mm.HideModule(L"winhttp.dll");

const uint8_t sc[] = { 0xB8, 0x37, 0x13, 0x00, 0x00, 0xC3 }; // mov eax, 0x1337; ret
ULONG_PTR exitCode = 0;
qmem::Injector::ExecuteShellcode(mm, sc, sizeof(sc), {}, &exitCode);

qmem::Injector::InjectReflective(mm, GetCurrentProcess(), "payload.dll");
```

## Public headers

| Header | Contents |
|--------|----------|
| `include/qmem/qmem.hpp` | `MemoryManager`, protection enum |
| `include/qmem/injector.hpp` | `Injector`, map/shellcode options |
| `include/qmem/result.hpp` | `Result<T>`, `Error`, `MakeError` |
| `include/qmem/logger.hpp` | `Logger`, `LogLevel` |

Legacy `bool` / `void*` APIs remain; prefer `*Ex` methods for diagnostics.

## Tests

| Target | Coverage |
|--------|----------|
| `test_result` | `Result` / `Error` |
| `test_logger` | levels, file sink, MT |
| `test_hide_module` | PEB unlink |
| `test_unhook` | ntdll `.text` restore |
| `test_shellcode` | ExecuteShellcode + SpoofStack |
| `test_reflective` | reflective map / no PEB |
| `test_pattern` / `test_external` | pattern scan |
| `test_hook` | inline hooks |
| `test_injection` / `test_advanced` / `test_notepad` | injection paths |
| `test_spawn` | hollow / doppelgang |

## Layout

```
include/qmem/   public API
src/            qmem.cpp, injector.cpp, logger.cpp, syscall_stub.asm
tests/          unit / integration tests
```

## Notes

- x64 only.
- Syscall path avoids hooked `ntdll` stubs where possible; call `UnhookNtdll` if in-memory hooks remain.
- `HideModule` refuses `ntdll.dll` and the process image.
- Reflective loads never appear in PEB module lists; use `MapOptions::outBase` to keep the remote base.
