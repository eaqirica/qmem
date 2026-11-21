; Indirect syscalls: SSN + gadget passed per-call (thread-safe).
; Signature:
;   NTSTATUS indirect_syscall(
;       uint32_t ssn, void* gadget,
;       void* a1, void* a2, void* a3, void* a4,
;       void* a5, void* a6, void* a7, void* a8,
;       void* a9, void* a10, void* a11)
;
; Win64 incoming: rcx=ssn, rdx=gadget, r8=a1, r9=a2,
;   [rsp+28h]=a3 .. [rsp+68h]=a11
; NT expects:     r10/rcx=a1, rdx=a2, r8=a3, r9=a4,
;   [rsp+28h]=a5 .. [rsp+58h]=a11

.code

indirect_syscall PROC
    mov     r11, rdx                      ; gadget
    ; Keep ssn in ecx until just before the jump

    mov     r10, r8                       ; a1
    mov     rdx, r9                       ; a2
    mov     r8,  qword ptr [rsp + 28h]    ; a3
    mov     r9,  qword ptr [rsp + 30h]    ; a4

    ; Shift stack args a5..a11 down by two slots so the kernel sees them
    ; at the standard NT positions ([rsp+28h] .. [rsp+58h]).
    mov     rax, qword ptr [rsp + 38h]    ; a5
    mov     qword ptr [rsp + 28h], rax
    mov     rax, qword ptr [rsp + 40h]    ; a6
    mov     qword ptr [rsp + 30h], rax
    mov     rax, qword ptr [rsp + 48h]    ; a7
    mov     qword ptr [rsp + 38h], rax
    mov     rax, qword ptr [rsp + 50h]    ; a8
    mov     qword ptr [rsp + 40h], rax
    mov     rax, qword ptr [rsp + 58h]    ; a9
    mov     qword ptr [rsp + 48h], rax
    mov     rax, qword ptr [rsp + 60h]    ; a10
    mov     qword ptr [rsp + 50h], rax
    mov     rax, qword ptr [rsp + 68h]    ; a11
    mov     qword ptr [rsp + 58h], rax

    mov     eax, ecx                      ; ssn
    jmp     r11
indirect_syscall ENDP

END
