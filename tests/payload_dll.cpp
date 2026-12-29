#include <windows.h>

// Minimal export-only DLL (linked with /NOENTRY) for reflective-injection tests.
// Absolute pointer forces a base relocation so remapping at a non-preferred VA works.
static int qmem_payload_value = 0x514D454D; // 'QMEM'

extern "C" __declspec(dllexport) int* qmem_payload_ptr = &qmem_payload_value;
