; Copyright (C) 2025-2026 Steel Security Advisors LLC
; SPDX-License-Identifier: Apache-2.0
;
; residue_win64.asm -- what the dead-stack harnesses need of the machine on
; Windows x64 when the compiler has no inline assembly (MSVC).
;
; tests/c/residue_frame.h says why each of these has to be written at this
; level (THE CALLING FRAME'S STACK POINTER, and WITHOUT INLINE ASSEMBLY).
; In short: a harness reads the stack below the frame that made a call, so
; it needs that frame's stack pointer and not an address near it; it must
; hold the registers a callee saves to the same values on both of its
; passes; and only a callee knows where its own home area is.  With a GNU
; compiler all three are inline assembly in the frame concerned.  Here they
; are functions, and written in assembly so that what each does to the
; stack is fixed by this file and is not a compiler's choice.
;
; MASM syntax, for ml64.  llvm-ml assembles it to the same COFF object, and
; that is how it was first run: linked into the MinGW build of the two
; stack tests in place of their inline assembly, under Wine.

.code

; uintptr_t residue_stack_pointer(void);
;
; The stack pointer of the frame that called this, as that frame's body has
; it.  A leaf: it writes nothing.  The call that reached it pushed a return
; address directly under that stack pointer, which is where the return
; address of the frame's next call goes too.
residue_stack_pointer PROC
        lea     rax, [rsp + 8]
        ret
residue_stack_pointer ENDP

; THE KEPT REGISTERS, four times over.  The Windows x64 convention keeps
; %rbx, %rbp, %rsi, %rdi, %r12 to %r15 and %xmm6 to %xmm15 across a call.
; Three functions below save and restore all of them, and two give each a
; value and look for it afterwards; the sequences are written once.
;
; Eight pushes leave the stack pointer eight bytes off a sixteen-byte
; boundary, as it was on entry; 200 more (ten vector registers, the callee's
; home area, and eight to realign) put it on one.  [rsp + 192] is the eight.
RESIDUE_SAVE_KEPT MACRO
        push    rbx
        .pushreg rbx
        push    rbp
        .pushreg rbp
        push    rsi
        .pushreg rsi
        push    rdi
        .pushreg rdi
        push    r12
        .pushreg r12
        push    r13
        .pushreg r13
        push    r14
        .pushreg r14
        push    r15
        .pushreg r15
        sub     rsp, 200
        .allocstack 200
        movaps  xmmword ptr [rsp + 32], xmm6
        .savexmm128 xmm6, 32
        movaps  xmmword ptr [rsp + 48], xmm7
        .savexmm128 xmm7, 48
        movaps  xmmword ptr [rsp + 64], xmm8
        .savexmm128 xmm8, 64
        movaps  xmmword ptr [rsp + 80], xmm9
        .savexmm128 xmm9, 80
        movaps  xmmword ptr [rsp + 96], xmm10
        .savexmm128 xmm10, 96
        movaps  xmmword ptr [rsp + 112], xmm11
        .savexmm128 xmm11, 112
        movaps  xmmword ptr [rsp + 128], xmm12
        .savexmm128 xmm12, 128
        movaps  xmmword ptr [rsp + 144], xmm13
        .savexmm128 xmm13, 144
        movaps  xmmword ptr [rsp + 160], xmm14
        .savexmm128 xmm14, 160
        movaps  xmmword ptr [rsp + 176], xmm15
        .savexmm128 xmm15, 176
ENDM

RESIDUE_RESTORE_KEPT MACRO
        movaps  xmm6, xmmword ptr [rsp + 32]
        movaps  xmm7, xmmword ptr [rsp + 48]
        movaps  xmm8, xmmword ptr [rsp + 64]
        movaps  xmm9, xmmword ptr [rsp + 80]
        movaps  xmm10, xmmword ptr [rsp + 96]
        movaps  xmm11, xmmword ptr [rsp + 112]
        movaps  xmm12, xmmword ptr [rsp + 128]
        movaps  xmm13, xmmword ptr [rsp + 144]
        movaps  xmm14, xmmword ptr [rsp + 160]
        movaps  xmm15, xmmword ptr [rsp + 176]
        add     rsp, 200
        pop     r15
        pop     r14
        pop     r13
        pop     r12
        pop     rdi
        pop     rsi
        pop     rbp
        pop     rbx
ENDM

; Every kept register given a value that is not zero.
RESIDUE_PATTERN_KEPT MACRO
        mov     rbx, 0b1b1b1b1b1b1b1b1h
        mov     rbp, 0b2b2b2b2b2b2b2b2h
        mov     rsi, 0b3b3b3b3b3b3b3b3h
        mov     rdi, 0b4b4b4b4b4b4b4b4h
        mov     r12, 0b5b5b5b5b5b5b5b5h
        mov     r13, 0b6b6b6b6b6b6b6b6h
        mov     r14, 0b7b7b7b7b7b7b7b7h
        mov     r15, 0b8b8b8b8b8b8b8b8h
        pcmpeqb xmm6, xmm6
        pcmpeqb xmm7, xmm7
        pcmpeqb xmm8, xmm8
        pcmpeqb xmm9, xmm9
        pcmpeqb xmm10, xmm10
        pcmpeqb xmm11, xmm11
        pcmpeqb xmm12, xmm12
        pcmpeqb xmm13, xmm13
        pcmpeqb xmm14, xmm14
        pcmpeqb xmm15, xmm15
ENDM

; %rdx: the OR of every difference between a kept register and the value
; RESIDUE_PATTERN_KEPT gave it (zero, if each still holds it).  Uses %r8,
; %xmm0 and %xmm1, and leaves %rax alone.
RESIDUE_DIFFERENCE_KEPT MACRO
        mov     rdx, 0b1b1b1b1b1b1b1b1h
        xor     rdx, rbx
        mov     r8, 0b2b2b2b2b2b2b2b2h
        xor     r8, rbp
        or      rdx, r8
        mov     r8, 0b3b3b3b3b3b3b3b3h
        xor     r8, rsi
        or      rdx, r8
        mov     r8, 0b4b4b4b4b4b4b4b4h
        xor     r8, rdi
        or      rdx, r8
        mov     r8, 0b5b5b5b5b5b5b5b5h
        xor     r8, r12
        or      rdx, r8
        mov     r8, 0b6b6b6b6b6b6b6b6h
        xor     r8, r13
        or      rdx, r8
        mov     r8, 0b7b7b7b7b7b7b7b7h
        xor     r8, r14
        or      rdx, r8
        mov     r8, 0b8b8b8b8b8b8b8b8h
        xor     r8, r15
        or      rdx, r8
        pcmpeqb xmm0, xmm0
        pand    xmm0, xmm6
        pand    xmm0, xmm7
        pand    xmm0, xmm8
        pand    xmm0, xmm9
        pand    xmm0, xmm10
        pand    xmm0, xmm11
        pand    xmm0, xmm12
        pand    xmm0, xmm13
        pand    xmm0, xmm14
        pand    xmm0, xmm15
        pcmpeqb xmm1, xmm1
        pcmpeqb xmm0, xmm1
        pmovmskb r8d, xmm0
        xor     r8d, 0ffffh
        or      rdx, r8
ENDM

; void residue_call_normalised(void (*row)(void));
;
; Calls `row` with every register the Windows x64 convention keeps across a
; call set to zero, and restores them afterwards.  What a callee saves of
; them lands in its frame; with this, that is the same in both passes
; (tests/c/test_stack_scrub.c, SCRUB_NORMALISE_REGISTERS).  %rbp is among
; them: MSVC keeps no frame pointer, so it holds whatever the harness last
; computed there.
residue_call_normalised PROC FRAME
        RESIDUE_SAVE_KEPT
        .endprolog
        mov     rax, rcx
        xor     ebx, ebx
        xor     ebp, ebp
        xor     esi, esi
        xor     edi, edi
        xor     r12d, r12d
        xor     r13d, r13d
        xor     r14d, r14d
        xor     r15d, r15d
        pxor    xmm6, xmm6
        pxor    xmm7, xmm7
        pxor    xmm8, xmm8
        pxor    xmm9, xmm9
        pxor    xmm10, xmm10
        pxor    xmm11, xmm11
        pxor    xmm12, xmm12
        pxor    xmm13, xmm13
        pxor    xmm14, xmm14
        pxor    xmm15, xmm15
        call    rax
        RESIDUE_RESTORE_KEPT
        ret
residue_call_normalised ENDP

; uint64_t residue_kept_registers(void);
; uint64_t residue_normalised_selftest(uint64_t (*leaf)(void), uint64_t *unrestored);
;
; residue_call_normalised() held to its two duties, in assembly because no C
; function can say what is in a register it does not own.  Every kept
; register is given a value that is not zero; `leaf`, which the caller makes
; residue_kept_registers(), is called through residue_call_normalised() and
; returns the OR of all of them as it finds them; afterwards each must hold
; the value it was given.  Returns what the leaf saw (zero, if every
; register reached it zeroed) and stores in *unrestored the OR of every
; difference found afterwards (zero, if every register came back).  The
; leaf's address comes from the caller because the two assemblers this file
; is written for do not agree on how to take the address of a code label.
residue_kept_registers PROC
        mov     rax, rbx
        or      rax, rbp
        or      rax, rsi
        or      rax, rdi
        or      rax, r12
        or      rax, r13
        or      rax, r14
        or      rax, r15
        pxor    xmm0, xmm0
        por     xmm0, xmm6
        por     xmm0, xmm7
        por     xmm0, xmm8
        por     xmm0, xmm9
        por     xmm0, xmm10
        por     xmm0, xmm11
        por     xmm0, xmm12
        por     xmm0, xmm13
        por     xmm0, xmm14
        por     xmm0, xmm15
        pxor    xmm1, xmm1
        pcmpeqb xmm0, xmm1
        pmovmskb edx, xmm0
        xor     edx, 0ffffh
        or      rax, rdx
        ret
residue_kept_registers ENDP

residue_normalised_selftest PROC FRAME
        RESIDUE_SAVE_KEPT
        .endprolog
        mov     [rsp + 192], rdx
        RESIDUE_PATTERN_KEPT
        call    residue_call_normalised
        RESIDUE_DIFFERENCE_KEPT
        mov     rcx, [rsp + 192]
        mov     [rcx], rdx
        RESIDUE_RESTORE_KEPT
        ret
residue_normalised_selftest ENDP

; uint64_t residue_kept_after(void (*routine)(void), uint64_t *home);
;
; Calls `routine` with every kept register holding a value and returns the
; OR of every difference found afterwards: zero, if the routine kept them
; all.  For a routine that is itself assembly, which no compiler holds to
; the convention (tests/c/test_stack_wipe_coverage.c: the stack wipe of a
; cl.exe build borrows %rdi).
;
; The routine's home area is this function's to reserve, the 32 bytes at
; its stack pointer.  It is filled first, and *home receives the OR of its
; four words afterwards: zero, if the routine left nothing there, which a
; routine that parks a kept register in its home area and forgets it does
; not (the register holds a value here; called from C it may hold zero).
residue_kept_after PROC FRAME
        RESIDUE_SAVE_KEPT
        .endprolog
        mov     [rsp + 192], rdx
        mov     rax, 0a5a5a5a5a5a5a5a5h
        mov     [rsp], rax
        mov     [rsp + 8], rax
        mov     [rsp + 16], rax
        mov     [rsp + 24], rax
        mov     rax, rcx
        RESIDUE_PATTERN_KEPT
        call    rax
        RESIDUE_DIFFERENCE_KEPT
        mov     rax, [rsp]
        or      rax, [rsp + 8]
        or      rax, [rsp + 16]
        or      rax, [rsp + 24]
        mov     rcx, [rsp + 192]
        mov     [rcx], rax
        mov     rax, rdx
        RESIDUE_RESTORE_KEPT
        ret
residue_kept_after ENDP

; void residue_home_poison(void);
; void residue_home_read(uint64_t out[4]);
; void residue_home_keep(uint64_t word);
;
; THE HOME AREA.  A caller reserves 32 bytes above the return address of
; every function it calls, and they are the callee's to write.  The first
; writes a pattern into its own, as a callee would; the second copies its own
; out; the third leaves its argument in the first word of its own and
; returns.  Called from one frame, they share one home area.
residue_home_poison PROC
        mov     rax, 0a5a5a5a5a5a5a5a5h
        mov     [rsp + 8], rax
        mov     [rsp + 16], rax
        mov     [rsp + 24], rax
        mov     [rsp + 32], rax
        ret
residue_home_poison ENDP

residue_home_read PROC
        mov     rax, [rsp + 8]
        mov     [rcx], rax
        mov     rax, [rsp + 16]
        mov     [rcx + 8], rax
        mov     rax, [rsp + 24]
        mov     [rcx + 16], rax
        mov     rax, [rsp + 32]
        mov     [rcx + 24], rax
        ret
residue_home_read ENDP

residue_home_keep PROC
        mov     [rsp + 8], rcx
        ret
residue_home_keep ENDP

END
