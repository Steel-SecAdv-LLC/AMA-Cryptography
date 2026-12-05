; Copyright (C) 2025-2026 Steel Security Advisors LLC
; SPDX-License-Identifier: Apache-2.0
;
; ama_stack_wipe_win64.asm
;
; The stack wipe of a library cl.exe builds for x64 (INVARIANT-6): the frame
; functions AMA_STACK_WIPE_BELOW() calls and the exported
; ama_secure_stack_wipe().  Assembled by ml64; src/c/ama_consttime.c, which
; holds every other build's, defines neither here, and
; src/c/internal/ama_stack_wipe.h says which builds those are.
;
; WHY NOT C.  A wipe must write every byte of the depth it is asked for and
; leave nothing of its own below it, and under cl.exe a C function cannot be
; held to either: the compiler lays out its frame, and x64 has no inline
; assembly to write the array with.  The C this replaces was measured on
; 2026-12-05, the first time any stack test ran on a library cl.exe built
; (19.52, /O2 with LTCG; tests/c/test_stack_wipe_coverage.c, all thirteen of
; its verdicts failed):
;   - the array was zeroed by a call to memset through a volatile pointer,
;     and the function carries a /GS cookie, whose check is a call as well.
;     A return address stayed 72 bytes below every depth, under the 32-byte
;     home area the frame function reserved for the callee;
;   - cl.exe puts a frame's padding at its top, under the return address.
;     The cap's fifteen scalars lay sixteen bytes lower than under a GNU
;     compiler, and those sixteen bytes were never written by anything;
;   - a frame of a page or more is probed by __chkstk, which is called, and
;     saves %r10 and %r11.  Its return address and %r11, a call-clobbered
;     register holding whatever the primitive last computed in it, stayed in
;     those same sixteen bytes;
;   - ama_secure_stack_wipe() kept a named word so that its frame held no
;     unwritten padding.  cl.exe put the word in the home area above the
;     return address and kept the padding.
;
; WHAT A FRAME FUNCTION DOES.  It allocates nothing, calls nothing and moves
; no stack pointer.  At entry [rsp] is its return address, the 32 bytes above
; it are the home area its caller reserved, and everything below is dead: the
; convention keeps no red zone, so those bytes may be overwritten at any
; time, and they are being cleared, not kept.  It zeroes exactly `depth` of
; them, from the return address down, and then its home area, which is
; inside the frame that is clearing its stack and which the primitive called
; from that frame may have written.  It leaves the return address the call
; pushed, and nothing else.
;
; %rdi.  `rep stosq` needs it and the convention keeps it across a call.  It
; is saved in the first home slot and declared there (.savereg), so that an
; unwind through this function restores it: the store that runs off a stack
; too small for the depth faults here, on the guard page.  The slot is
; zeroed by the last instruction before `ret`.  Until that instruction the
; slot holds what the unwind data says it holds; after it the function is
; at `ret`, which the unwinder reads as an epilogue and for which it
; consults no unwind code.
;
; TOP DOWN FIRST, as in the GNU form (ama_consttime.c says what was measured
; there).  The wide store runs upward from the lowest byte, which on a stack
; too small for the depth is past the guard page.  So one zero word is
; written per 4,096 bytes from the top down first; the first to leave the
; stack lands on its guard, and the system either grows the stack or raises
; the overflow there.  __chkstk probes the same way, below the stack pointer.
;
; The direction flag is clear at every function boundary.  %rax, %rcx and
; %rdx are call-clobbered; they hold zero, zero and a stack address on
; return.

.code

; `routine` and `depth`, not shorter names: NAME is a directive, and a macro
; parameter spelled like one is not a parameter.
AMA_STACK_WIPE_BODY MACRO routine, depth
routine PROC FRAME
        mov     qword ptr [rsp + 8], rdi
        .savereg rdi, 8
        .endprolog
        lea     rdx, [rsp - depth]
        lea     rdi, [rsp - 8]
routine&_probe:
        mov     qword ptr [rdi], 0
        sub     rdi, 4096
        cmp     rdi, rdx
        jae     routine&_probe
        mov     rdi, rdx
        mov     ecx, depth / 8
        xor     eax, eax
        rep stosq
        mov     rdi, qword ptr [rsp + 8]
        mov     qword ptr [rsp + 16], rax
        mov     qword ptr [rsp + 24], rax
        mov     qword ptr [rsp + 32], rax
        mov     qword ptr [rsp + 8], rax
        ret
routine ENDP
ENDM

; One function per depth: the list src/c/internal/ama_stack_wipe.h declares
; and src/c/ama_consttime.c defines for every other build
; (tests/test_stack_scrub_surface.py holds the three equal).
AMA_STACK_WIPE_FRAME MACRO depth
        AMA_STACK_WIPE_BODY ama_stack_wipe_frame_&depth, depth
ENDM

AMA_STACK_WIPE_FRAME 1024
AMA_STACK_WIPE_FRAME 2048
AMA_STACK_WIPE_FRAME 4096
AMA_STACK_WIPE_FRAME 8192
AMA_STACK_WIPE_FRAME 16384
AMA_STACK_WIPE_FRAME 24576
AMA_STACK_WIPE_FRAME 45056
AMA_STACK_WIPE_FRAME 49152
AMA_STACK_WIPE_FRAME 77824
AMA_STACK_WIPE_FRAME 176128
AMA_STACK_WIPE_FRAME 196608

; The exported wipe is the same routine under its public name, at the public
; depth (AMA_STACK_WIPE_BYTES, 4096): its caller's dead stack is directly
; below its own return address, and a C function that called a frame
; function would lay a frame of its own there first, alignment padding
; included, which nothing writes.  The shared library exports it by name
; (CMakeLists.txt): a symbol no C translation unit defines takes no
; __declspec(dllexport).
AMA_STACK_WIPE_BODY ama_secure_stack_wipe, 4096

END
