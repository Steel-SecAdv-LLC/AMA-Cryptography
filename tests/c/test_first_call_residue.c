/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file test_first_call_residue.c
 * @brief The first call a process makes into the library leaves no more of
 *        its input on the stack than any later one (INVARIANT-6).
 *
 * WHY THIS FILE EXISTS
 * --------------------
 * tests/c/test_stack_scrub.c calls each entry point twice in one process and
 * compares what the two calls leave.  One thing happens once per process and
 * is in neither: the first call through a lazily bound slot of the procedure
 * linkage table runs the dynamic linker's trampoline
 * (_dl_runtime_resolve_xsavec on x86-64, _dl_runtime_resolve on AArch64),
 * and the trampoline stores the register file on the stack below the function
 * that made the call.  Whatever that function had in a vector register is
 * then in memory, as deep as the register file is large.
 *
 * Measured 2026-12-05 (gcc 13.3, Release, glibc 2.39, an AVX-512 host), on a
 * program linked against the static archive with the linker's default lazy
 * binding, whose first call into the library was ama_hmac_sha256, run on two
 * keys: 77 bytes of dead stack differed between the two after the call had
 * returned, 2,721 to 2,896 bytes below the caller, under a wipe of 2,048.
 * The same day the public exit was given a call of its own into libc
 * (pthread_once, to read the CPU's register-clear level), and on such a
 * program ama_base64_encode then left 47 bytes, 2,321 to 2,400 below.  The
 * shared library is linked -z now and was never affected; the archive is
 * linked by whoever consumes it.
 *
 * The cure is in the objects: the library is compiled -fno-plt
 * (CMakeLists.txt), so its calls into libc load their targets from GOT slots
 * the loader fills at start-up, and no call it makes can enter the
 * trampoline, however its consumer links.
 *
 * HOW IT IS MEASURED
 * ------------------
 * This program IS such a consumer: it links the static test archive with
 * -Wl,-z,lazy.  For each row the parent forks three children, which share
 * one address-space layout.  A child makes the row's call as the first thing
 * it does with the library, on input 0, on input 0 again or on input 1,
 * then copies the 64 KiB below its calling frame into a pipe.  The parent,
 * which calls nothing of the library's, compares:
 *
 *   - the two input-0 children must agree byte for byte, or the row is not
 *     deterministic and is not judged (a failure, not a pass);
 *   - no byte may differ between input 0 and input 1.
 *
 * CONTROL.  A row that loads a word of its input into a vector register and
 * calls getppid() through a slot of this program's own table, in assembly,
 * so that it is lazily bound whatever flags compiled this file.  The
 * trampoline runs, and the control must be SEEN: if it is not, the program
 * was not bound lazily (LD_BIND_NOW, a linker that ignored -z lazy) or the
 * dead stack is not being read where the trampoline writes, and nothing
 * below would mean anything.  The run stops there, failed.
 *
 * ONE-TIME SET-UP.  Six of the rows (ama_hkdf, ama_sha3_256,
 * ama_hmac_sha3_256, ama_aes256_gcm_encrypt, and with the native PQC group
 * ama_chacha20poly1305_encrypt and ama_argon2id) are entry points whose
 * first call also runs the dispatcher's initialisation, inside the call and
 * with the caller's input already in reach.  Measured the same day on the
 * same host: it leaves 615 to 646 non-zero bytes down to 25,080 to 29,304
 * bytes below the caller, under wipes of 8 KiB and less, and in 25 runs of
 * each not one of them differed between two runs on one input or between
 * the two inputs.  That is what these rows hold.  It is measured with
 * AMA_DISPATCH_NO_AUTOTUNE set, as main() sets it: with the auto-tuner
 * running, the set-up times its kernels and names a cache file after the
 * process id, the dead stack differs from run to run, and this design
 * cannot judge it.
 *
 * Linux, x86-64 and AArch64, uninstrumented; every other target skips (77).
 * Mach-O binds through its own stubs and is not measured by this (AGENTS.md
 * section 11).
 */

/* fork, pipe, setenv and waitpid, under -std=c11. */
#if !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "residue_frame.h"

/* Only what puts the vector registers in their initial state, and only
 * where this test runs: anywhere else nothing below calls regfile_set_up(),
 * and a MinGW build carried it as an unused function. */
#if defined(__linux__)
#define REGFILE_RESET_ONLY 1
#include "residue_regfile.h"
#endif

#if defined(__linux__) && defined(RESIDUE_STACK_POINTER) && defined(RESIDUE_REGFILE) \
    && !defined(RESIDUE_FRAME_VIA_CALLS)

#include <stdlib.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#include "ama_cryptography.h"

#define DEAD_BYTES (64u * 1024u)
#define INPUT_BYTES 64u

/* The control's lazily bound call (the header, CONTROL).  One word of the
 * input in the first vector register, then a call through this program's own
 * procedure linkage table.  Assembly, so that no compiler flag turns the
 * call into a load from the GOT.
 *
 * Global and hidden, as the entry stub below is, not file-local: under
 * -fno-plt the C that calls them loads their addresses from the GOT, and
 * for two local symbols of one section the AArch64 linker made one GOT slot
 * (binutils 2.42).  The first AArch64 run entered the control where it
 * meant to enter the stub.
 *
 * A LANDING PAD FIRST, on AArch64.  The build is compiled
 * -mbranch-protection=standard, and where every object and the C runtime
 * carry the BTI note the executable's pages are mapped PROT_BTI: an
 * indirect call -- which is what a GOT-loaded address makes -- must then
 * land on `bti c`, and these two functions are the only ones in the program
 * that no compiler wrote.  Without it the first child died of SIGILL
 * ("FAIL control: a child did not return its stack": Ubuntu 26.04's
 * toolchain under QEMU, 2026-12-05; 24.04's C runtime carries no note, so
 * nothing was enforced where this was first run).  `hint #34` is `bti c` in
 * the encoding every assembler accepts, and a no-op on a CPU without BTI. */
#if defined(__x86_64__)
__asm__(".text\n"
        "\t.globl first_call_control_lazy\n"
        "\t.hidden first_call_control_lazy\n"
        "\t.type first_call_control_lazy, @function\n"
        "first_call_control_lazy:\n"
        "\tsubq $8, %rsp\n"
        "\tmovq %rdi, %xmm0\n"
        "\tpunpcklqdq %xmm0, %xmm0\n"
        "\txorl %edi, %edi\n"
        "\tcall getppid@PLT\n"
        "\tpxor %xmm0, %xmm0\n"
        "\taddq $8, %rsp\n"
        "\tret\n"
        "\t.size first_call_control_lazy, .-first_call_control_lazy\n");
#else
__asm__(".text\n"
        "\t.globl first_call_control_lazy\n"
        "\t.hidden first_call_control_lazy\n"
        "\t.type first_call_control_lazy, %function\n"
        "first_call_control_lazy:\n"
        "\thint #34\n"
        "\tstp x29, x30, [sp, #-16]!\n"
        "\tmov x29, sp\n"
        "\tfmov d0, x0\n"
        "\tmov x0, #0\n"
        "\tbl getppid\n"
        "\tfmov d0, xzr\n"
        "\tldp x29, x30, [sp], #16\n"
        "\tret\n"
        "\t.size first_call_control_lazy, .-first_call_control_lazy\n");
#endif
void first_call_control_lazy(uint64_t word);

/* A CHILD'S REGISTERS, MADE THE SAME.  The trampoline stores the registers
 * a call may clobber, the resolver below it pushes the ones it must keep,
 * and a child inherits all of them from its parent.  The control differed
 * between two children on the same input each of the first three times it
 * ran: in two bytes (the child's process id, in a scratch register), then
 * in one (what the parent's last loop had left in a vector register), then
 * in six (the parent's read count in %rbx, which the trampoline pushes).
 * So a child enters its measurement through this stub, which zeroes every
 * general register but the two arguments and the stack pointer and does
 * not return, and the measurement begins by putting the whole vector file
 * in its initial state (REGFILE_RESET(), tests/c/residue_regfile.h).  What
 * a child's stack then holds is a function of its input and of nothing
 * else.
 *
 * WHICH INPUT IT IS is not an argument, for the same reason: the fourth run
 * failed three rows on one byte each, 32 and 48 bytes below the caller,
 * which was this file's own 0 or 1 in a register the entry point pushed.
 * The input is written to g_in before the stub is entered, both inputs to
 * the same address, and no register carries anything of it across. */
#if defined(__x86_64__)
__asm__(".text\n"
        "\t.globl first_call_child_enter\n"
        "\t.hidden first_call_child_enter\n"
        "\t.type first_call_child_enter, @function\n"
        "first_call_child_enter:\n"
        "\txorl %eax, %eax\n\txorl %ecx, %ecx\n\txorl %edx, %edx\n\txorl %ebx, %ebx\n"
        "\txorl %ebp, %ebp\n"
        "\txorl %r8d, %r8d\n\txorl %r9d, %r9d\n\txorl %r10d, %r10d\n\txorl %r11d, %r11d\n"
        "\txorl %r12d, %r12d\n\txorl %r13d, %r13d\n\txorl %r14d, %r14d\n\txorl %r15d, %r15d\n"
        "\tandq $-16, %rsp\n"
        "\tcall first_call_child_body\n"
        "\tud2\n"
        "\t.size first_call_child_enter, .-first_call_child_enter\n");
#else
__asm__(".text\n"
        "\t.globl first_call_child_enter\n"
        "\t.hidden first_call_child_enter\n"
        "\t.type first_call_child_enter, %function\n"
        "first_call_child_enter:\n"
        "\thint #34\n"
        "\tmov x2, #0\n\tmov x3, #0\n\tmov x4, #0\n\tmov x5, #0\n\tmov x6, #0\n\tmov x7, #0\n"
        "\tmov x8, #0\n"
        "\tmov x9, #0\n\tmov x10, #0\n\tmov x11, #0\n\tmov x12, #0\n\tmov x13, #0\n"
        "\tmov x14, #0\n\tmov x15, #0\n\tmov x16, #0\n\tmov x17, #0\n\tmov x19, #0\n"
        "\tmov x20, #0\n\tmov x21, #0\n\tmov x22, #0\n\tmov x23, #0\n\tmov x24, #0\n"
        "\tmov x25, #0\n\tmov x26, #0\n\tmov x27, #0\n\tmov x28, #0\n\tmov x29, #0\n"
        "\tbl first_call_child_body\n"
        "\tbrk #1\n"
        "\t.size first_call_child_enter, .-first_call_child_enter\n");
#endif
void first_call_child_enter(void (*call)(const uint8_t *in), int fd);
__attribute__((visibility("hidden"), used)) void first_call_child_body(void (*call)(const uint8_t *in),
                                                                       int fd);

static uint8_t g_in[INPUT_BYTES];
static uint8_t g_out[160];
#if defined(AMA_FIRST_CALL_PQC_GROUP)
static uint8_t g_pk[4096], g_sk[8192];
#endif
static volatile uint8_t g_sink;

/* One of the two inputs, into the one buffer every row reads. */
RESIDUE_NOINLINE static void fill_input(int input) {
    for (size_t i = 0; i < INPUT_BYTES; i++) {
        g_in[i] = input ? (uint8_t)(0xC3u ^ (i * 7u)) : (uint8_t)(0x11u + i * 3u);
    }
}

static void row_control(const uint8_t *in) {
    uint64_t word;
    memcpy(&word, in, sizeof word);
    first_call_control_lazy(word);
}

static void row_base64_encode(const uint8_t *in) {
    size_t n = 0;
    (void)ama_base64_encode((char *)g_out, sizeof g_out, in, 48, AMA_BASE64_STANDARD_PADDED, &n);
}

static void row_hmac_sha256(const uint8_t *in) {
    ama_hmac_sha256(in, 32, in + 32, 32, g_out);
}

static void row_pbkdf2(const uint8_t *in) {
    (void)ama_pbkdf2_hmac_sha256(in, 32, in + 32, 16, 2, g_out, 32);
}

static void row_ed25519_sign(const uint8_t *in) {
    (void)ama_ed25519_sign(g_out, in + 32, 16, in);
}

/* The rows whose first call also initialises the dispatcher. */
static void row_hkdf(const uint8_t *in) {
    (void)ama_hkdf(in, 16, in + 16, 32, in + 48, 8, g_out, 64);
}

static void row_sha3_256(const uint8_t *in) {
    (void)ama_sha3_256(in, INPUT_BYTES, g_out);
}

static void row_hmac_sha3_256(const uint8_t *in) {
    (void)ama_hmac_sha3_256(in, 32, in + 32, 32, g_out);
}

static void row_aes256_gcm_encrypt(const uint8_t *in) {
    (void)ama_aes256_gcm_encrypt(in, in + 32, in + 44, 16, NULL, 0, g_out, g_out + 64);
}

#if defined(AMA_FIRST_CALL_PQC_GROUP)
static void row_chacha20poly1305_encrypt(const uint8_t *in) {
    (void)ama_chacha20poly1305_encrypt(in, in + 32, in + 44, 16, NULL, 0, g_out, g_out + 64);
}

static void row_argon2id(const uint8_t *in) {
    (void)ama_argon2id(in, 32, in + 32, 16, 1, 8, 1, g_out, 32);
}

static void row_kyber_keypair(const uint8_t *in) {
    (void)ama_kyber_keypair_from_seed(in, in + 32, g_pk, g_sk);
}

static void row_dilithium_keypair(const uint8_t *in) {
    (void)ama_dilithium_keypair_from_seed(in, g_pk, g_sk);
}

static void row_secp256k1_pubkey(const uint8_t *in) {
    (void)ama_secp256k1_pubkey_from_privkey(in, g_out);
}

static void row_x25519_key_exchange(const uint8_t *in) {
    (void)ama_x25519_key_exchange(g_out, in, in + 32);
}
#endif

struct row {
    const char *name;
    void (*call)(const uint8_t *in);
};

static const struct row g_rows[] = {
    { "ama_base64_encode", row_base64_encode },
    { "ama_hmac_sha256", row_hmac_sha256 },
    { "ama_pbkdf2_hmac_sha256", row_pbkdf2 },
    { "ama_ed25519_sign", row_ed25519_sign },
    { "ama_hkdf", row_hkdf },
    { "ama_sha3_256", row_sha3_256 },
    { "ama_hmac_sha3_256", row_hmac_sha3_256 },
    { "ama_aes256_gcm_encrypt", row_aes256_gcm_encrypt },
#if defined(AMA_FIRST_CALL_PQC_GROUP)
    { "ama_chacha20poly1305_encrypt", row_chacha20poly1305_encrypt },
    { "ama_argon2id", row_argon2id },
    { "ama_kyber_keypair_from_seed", row_kyber_keypair },
    { "ama_dilithium_keypair_from_seed", row_dilithium_keypair },
    { "ama_secp256k1_pubkey_from_privkey", row_secp256k1_pubkey },
    { "ama_x25519_key_exchange", row_x25519_key_exchange },
#endif
};

static uint8_t g_dump[3][DEAD_BYTES];

/* Lays the poison over the stack the row is about to run on. */
RESIDUE_NOINLINE static void poison(void) {
    volatile uint8_t dead[DEAD_BYTES + 1024u];
    for (size_t i = 0; i < sizeof dead; i++) {
        dead[i] = RESIDUE_POISON_BYTE;
    }
    g_sink = dead[sizeof dead / 2];
}

/* The child, entered through the stub: the call, then the 64 KiB below this
 * frame, copied by a loop that calls nothing, before anything else can run
 * there.  It does not return. */
void first_call_child_body(void (*call)(const uint8_t *in), int fd) {
    static uint8_t copy[DEAD_BYTES];
    uintptr_t sp;
    volatile uint8_t *to = copy;
    const volatile uint8_t *from;
    size_t done = 0;

    REGFILE_RESET();
    poison();
    call(g_in);
    RESIDUE_STACK_POINTER(sp);
    from = (const volatile uint8_t *)(sp - DEAD_BYTES);
    for (size_t i = 0; i < DEAD_BYTES; i++) {
        to[i] = from[i];
    }
    while (done < DEAD_BYTES) {
        ssize_t n = write(fd, copy + done, DEAD_BYTES - done);
        if (n <= 0) {
            _exit(3);
        }
        done += (size_t)n;
    }
    _exit(0);
}

/* Runs one child and reads its dead stack into `dump`.  0 on success. */
static int run_child(void (*call)(const uint8_t *in), int input, uint8_t *dump) {
    int fds[2], status = 0;
    size_t got = 0;
    pid_t pid;

    if (pipe(fds) != 0) {
        return -1;
    }
    pid = fork();
    if (pid < 0) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    if (pid == 0) {
        close(fds[0]);
        fill_input(input);
        first_call_child_enter(call, fds[1]);
        _exit(4); /* not reached */
    }
    close(fds[1]);
    while (got < DEAD_BYTES) {
        ssize_t n = read(fds[0], dump + got, DEAD_BYTES - got);
        if (n <= 0) {
            break;
        }
        got += (size_t)n;
    }
    close(fds[0]);
    if (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        return -1;
    }
    return got == DEAD_BYTES ? 0 : -1;
}

/* How many bytes differ, and the depths below the calling frame of the
 * shallowest and the deepest that do. */
static size_t differing(const uint8_t *a, const uint8_t *b, size_t *shallow, size_t *deep) {
    size_t n = 0;
    *shallow = 0;
    *deep = 0;
    for (size_t i = 0; i < DEAD_BYTES; i++) {
        if (a[i] != b[i]) {
            size_t depth = DEAD_BYTES - i;
            if (n == 0) {
                *deep = depth;
            }
            *shallow = depth;
            n++;
        }
    }
    return n;
}

/* The three children of one row.  Returns the bytes that differ between the
 * two inputs, or (size_t)-1 when the row could not be judged. */
static size_t measure(const char *name, void (*call)(const uint8_t *in), size_t *shallow,
                      size_t *deep) {
    size_t unstable;

    for (int child = 0; child < 3; child++) {
        if (run_child(call, child == 2, g_dump[child]) != 0) {
            printf("FAIL %s: a child did not return its stack\n", name);
            return (size_t)-1;
        }
    }
    unstable = differing(g_dump[0], g_dump[1], shallow, deep);
    if (unstable != 0) {
        printf("FAIL %s: %zu byte(s) differ between two runs on the same input (%zu to %zu "
               "below the caller): the first call is not deterministic and cannot be judged\n",
               name, unstable, *shallow, *deep);
        return (size_t)-1;
    }
    return differing(g_dump[0], g_dump[2], shallow, deep);
}

int main(void) {
    size_t n, shallow, deep;
    int failures = 0;

    /* The dispatcher times its kernels at its first use and names a cache
     * file after the process id; with this set it does neither, and the rows
     * that reach it are deterministic (the header, ONE-TIME SET-UP). */
    if (setenv("AMA_DISPATCH_NO_AUTOTUNE", "1", 1) != 0 || regfile_set_up() != 0) {
        return 1;
    }

    n = measure("control", row_control, &shallow, &deep);
    if (n == (size_t)-1) {
        return 1;
    }
    if (n == 0) {
        printf("FAIL control: a lazily bound call made with a word of the input in a vector "
               "register left nothing that differs in the %u bytes below the caller: this "
               "program is not bound lazily, or the dead stack is not read where the "
               "trampoline writes\n",
               DEAD_BYTES);
        return 1;
    }
    printf("ok   control: the lazy-binding trampoline is seen, %zu byte(s) of the input %zu to "
           "%zu below the caller\n",
           n, shallow, deep);

    for (size_t i = 0; i < sizeof g_rows / sizeof g_rows[0]; i++) {
        n = measure(g_rows[i].name, g_rows[i].call, &shallow, &deep);
        if (n == (size_t)-1) {
            failures++;
        } else if (n != 0) {
            printf("FAIL %-36s first call of a process: %zu byte(s) of dead stack depend on the "
                   "input, %zu to %zu below the caller\n",
                   g_rows[i].name, n, shallow, deep);
            failures++;
        } else {
            printf("ok   %-36s first call of a process: nothing below the caller depends on "
                   "the input\n",
                   g_rows[i].name);
        }
    }

    if (failures != 0) {
        printf("%d row(s) failed\n", failures);
        return 1;
    }
    printf("%zu first call(s) under lazy binding: no input-dependent byte in the %u below the "
           "caller\n",
           sizeof g_rows / sizeof g_rows[0], DEAD_BYTES);
    return 0;
}

#else

int main(void) {
    printf("SKIP: Linux on x86-64 or AArch64 with GNU C inline assembly, uninstrumented, only\n");
    return 77;
}

#endif
