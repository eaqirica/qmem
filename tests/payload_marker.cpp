#include <windows.h>

// Signals the parent test that the hollowed / doppelgänged image actually ran.
int main() {
    HANDLE evt = CreateEventW(nullptr, TRUE, FALSE, L"Local\\qmem_spawn_ok");
    if (evt) {
        SetEvent(evt);
        // Keep process alive briefly so the parent can observe it
        Sleep(5000);
        CloseHandle(evt);
    }
    return 0;
}
