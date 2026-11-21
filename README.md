# qmem

`qmem` is a high-performance, low-level Windows memory manipulation and DLL injection library written in C++. It is engineered for advanced process interaction, providing sophisticated capabilities such as bypassing user-mode API hooks via indirect syscalls and performing high-fidelity manual mapping of DLLs.

## 🚀 Key Features

### 🛡️ Stealth & Evasion
- **Indirect Syscalls:** Bypasses user-mode API hooks (e.g., from EDR/AV) by dynamically locating syscall gadgets within `ntdll.dll` and executing syscalls via an indirect `jmp` to the gadget.
- **Dynamic SSN Resolution:** Automatically resolves System Service Numbers (SSNs), even when standard `ntdll` stubs are hooked, by scanning for nearby clean syscall instructions.

### 🧠 Advanced Memory Manipulation
- **`MemoryManager` Class:** A comprehensive abstraction for:
    - **Memory Management:** Allocation, deallocation, and protection (`NtAllocateVirtualMemory`, `NtFreeVirtualMemory`, `NtProtectVirtualMemory`).
    - **Memory I/O:** Reading and writing memory (`NtReadVirtualMemory`, `NtWriteVirtualMemory`).
    - **Code Patching:** Replacing code in memory (`ReplaceCode`).
    - **Pattern Scanning:** Efficient signature-based memory searching.
- **Inline Hooking:** A sophisticated hooking mechanism using absolute 64-bit jumps, allowing for intercepting function calls with a minimal footprint.

### 💉 Advanced DLL Injection
- **Manual Mapping:** A complete, high-fidelity manual mapper that handles:
    - PE header parsing and section mapping.
    - Base relocation application.
    - Import and Delay-Import resolution in the target process.
    - TLS (Thread Local Storage) callback execution.
    - Exception table registration (`RtlAddFunctionTable`).
    - `DllMain` invocation.
- **Thread Hijacking:** Suspends a remote thread, modifies its context to execute arbitrary code, and restores the original state.
- **Asynchronous Injection (APC):** Uses User APCs (including special non-alertable APCs for modern Windows) or classic APCs to execute code in a remote thread.
- **Module Stomping:** Overwrites an existing loaded module in a target process with a new DLL to evade detection.
- **LdrLoadDll Injection:** Efficiently loads modules in a target process using `LdrLoadDll` via `RemoteCall`.
- **Process Hollowing:** Creates a new process in a suspended state and replaces its image with a payload.
- **Doppelgänger Injection:** Uses Transactional NTFS (TxF) or "ghostly" hollowing to inject a payload into a process with minimal footprint.

### 🔍 Remote Process Exploration
- **Module Discovery:** Locate loaded modules in a remote process by name.
- **Export Resolution:** Resolve function addresses by name or ordinal in a remote process, including handling forwarded exports.
- **Remote Execution:** Execute arbitrary code or call remote functions (`RemoteCall`) using custom-injected stubs.

## 💻 Requirements

- **Architecture:** Windows x64 (64-bit)
- **Compiler:** C++17 or higher (MSVC recommended)
- **Build Tools:** 
    - CMake (3.15+)
    - MASM (Microsoft Macro Assembler)

## 🛠️ Building the Project

1. Open a Developer Command Prompt for Visual Studio.
2. Navigate to the project directory:
   ```bash
   cd path/to/qmem
   ```
3. Create a build directory and configure with CMake:
   ```bash
   mkdir build
   cd build
   cmake ..
   ```
4. Build the project:
   ```bash
   cmake --build . --config Release
   ```

## 📂 Project Structure

- `include/qmem/`: Public header files.
    - `qmem.hpp`: Core `MemoryManager` class.
    - `injector.hpp`: `Injector` class for DLL injection.
- `src/`: Implementation files.
    - `qmem.cpp`: `MemoryManager` implementation.
    - `injector.cpp`: `Injector` implementation.
    - `syscall_stub.asm`: Assembly stubs for indirect syscalls.
- `tests/`: Unit tests for various functionalities.
- `build/`: Build artifacts (generated).

## 📖 Usage Examples

### Basic Memory Management

```cpp
#include <qmem/qmem.hpp>
#include <windows.h>
#include <iostream>

int main() {
    try {
        qmem::MemoryManager mm(GetCurrentProcess());

        // 1. Memory Allocation & I/O
        void* buffer = mm.Alloc(1024, qmem::Protection::ReadWrite);
        if (buffer) {
            int value = 42;
            mm.Write(buffer, &value, sizeof(value));

            int readValue = 0;
            mm.Read(buffer, &readValue, sizeof(readValue));
            std::cout << "[+] Read value: " << readValue << std::endl;

            mm.Dealloc(buffer);
        }

        // 2. Pattern Scanning
        // (Assuming we wrote a pattern to memory elsewhere)
        uintptr_t found_addr = mm.FindPattern(reinterpret_cast<uintptr_t>(buffer), 1024, "48 8B 05 ?? ?? ?? ??");
        if (found_addr) {
            std::cout << "[+] Pattern found at: " << (void*)found_addr << std::endl;
        }

    } catch (const std::exception& e) {
        std::cerr << "[-] Error: " << e.what() << std::endl;
    }
    return 0;
}
```

### Advanced Injection Techniques

```cpp
#include <qmem/injector.hpp>
#include <qmem/qmem.hpp>
#include <windows.h>
#include <iostream>

int main() {
    try {
        qmem::MemoryManager mm(GetCurrentProcess());
        HANDLE hTarget = /* ... get target process handle ... */;

        // 1. Manual Mapping
        if (qmem::Injector::InjectManualMap(mm, hTarget, "C:\\path\\to\\your.dll")) {
            std::cout << "[+] Successfully injected via Manual Map!" << std::endl;
        }

        // 2. APC Injection (Asynchronous)
        // Uses User APCs for modern Windows or classic APCs as fallback
        void* remoteFn = /* ... address of function to call ... */;
        if (qmem::Injector::InjectAPC(mm, hTarget, remoteFn, 0x1, 0x2, 0)) {
            std::cout << "[+] Successfully injected via APC!" << std::endl;
        }

        // 3. Thread Hijacking (Synchronous)
        // Suspends a thread, executes code, and restores context
        HANDLE hThread = /* ... get target thread handle ... */;
        qmem::RemoteStub hijackStub{};
        if (qmem::Injector::InjectThreadHijack(mm, hTarget, remoteFn, 0x1, 0x2, 0, hThread, &hijackStub)) {
            std::cout << "[+] Successfully injected via Thread Hijack!" << std::endl;
            // Note: When using hijack with an outStub, you must WaitAndFreeStub
            qmem::Injector::WaitAndFreeStub(mm, hijackStub);
        }

        // 4. Module Stomping
        // Overwrites an existing loaded module with the target DLL
        if (qmem::Injector::InjectModuleStomp(mm, hTarget, "user32.dll", "C:\\path\\to\\your.dll")) {
            std::cout << "[+] Successfully injected via Module Stomp!" << std::endl;
        }

    } catch (const std::exception& e) {
        std::cerr << "[-] Error: " << e.what() << std::endl;
    }
    return 0;
}
```

### Process Spawning & Hollowing

```cpp
#include <qmem/injector.hpp>
#include <iostream>

int main() {
    try {
        // 1. Process Hollowing
        qmem::SpawnedProcess hollowed;
        if (qmem::Injector::ProcessHollow(L"C:\\Windows\\System32\\notepad.exe", "C:\\path\\to\\payload.exe", hollowed)) {
            std::cout << "[+] Successfully hollowed process: " << hollowed.pid << std::endl;
            // ... use hollowed.hProcess ...
        }

        // 2. Doppelgänger Injection
        qmem::SpawnedProcess doppelganger;
        if (qmem::Injector::ProcessDoppelgang(L"C:\\Windows\\System32\\notepad.exe", "C:\\path\\to\\payload.exe", doppelganger)) {
            std::cout << "[+] Successfully dopplegänger injected: " << doppelganger.pid << std::endl;
            // ... use doppelganger.hProcess ...
        }

    } catch (const std::exception& e) {
        std::cerr << "[-] Error: " << e.what() << std::endl;
    }
    return 0;
}
```

## 📜 License

MIT License

Copyright (c) 2026

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
