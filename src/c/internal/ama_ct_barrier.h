/* Copyright (C) 2025-2026 Steel Security Advisors LLC */
/* SPDX-License-Identifier: Apache-2.0 */
/**
 * @file ama_ct_barrier.h
 * @brief Optimizer value barrier for constant-time selection code.
 *
 * WHY THIS EXISTS
 *
 * The standard branch-free selection idiom
 *
 *     uint64_t mask = (uint64_t)0 - (uint64_t)secret_bit;   // 0 or ~0
 *     out_hi ^= v_hi & mask;
 *     out_lo ^= v_lo & mask;
 *
 * is constant-time in the C abstract machine and *not necessarily*
 * constant-time in the emitted object code.  The compiler can prove that
 * `mask` only ever takes the values 0 and ~0, that the accumulation is the
 * identity when `mask == 0`, and that it is therefore skippable — so it
 * inserts a branch on the secret bit and jumps over the accumulation.
 * Nothing in the C standard forbids this: timing is not an observable
 * behaviour, so a source-level mask carries no guarantee.
 *
 * The concrete shape this defends against, at the GHASH accumulation in
 * ama_aes_gcm.c, would be
 *
 *     bt   %r14d, %ebp        ; test bit i of the running accumulator
 *     jae  .Lskip             ; ...and branch over the accumulation
 *
 * where the accumulator is a function of the secret GHASH subkey H from
 * the second block onward.  An earlier revision of this comment asserted
 * clang 18 emitted exactly that without the barrier; the audit M24
 * re-measurement (see the barrier's use site in ama_aes_gcm.c) could not
 * reproduce it on clang 18.1.3 — removing the barrier there is
 * byte-identical — and the claim is withdrawn in both places.  The barrier
 * is FORWARD INSURANCE: nothing stops the next optimizer release from
 * making the transformation, the divergence would be silent (both builds
 * pass every functional test, because the results are identical), and
 * relying on which optimizer happens to be in use is not a security
 * property.
 *
 * WHAT THE BARRIER DOES
 *
 * `ama_ct_value_barrier_u64(v)` returns `v`, but launders it through an
 * empty inline-asm block with a register in/out constraint.  The compiler
 * must materialise the value in a register and hand it to an opaque
 * instruction sequence, so it loses the range information ("this is 0 or
 * ~0") that the branch-conversion depends on.  The generated code is one
 * extra register move at worst, and the accumulation stays unconditional.
 *
 * This is the same construction as BoringSSL's `value_barrier_*` and
 * HACL*'s secret-independence primitives.  The asm block is deliberately
 * NOT `__volatile__`: it has an output operand that is always used, so it
 * cannot be discarded, and leaving it non-volatile lets the scheduler move
 * it freely.  Common-subexpression elimination across loop iterations is
 * not a concern because each iteration passes a distinct value.
 *
 * WHERE TO USE IT
 *
 * Apply it to the *mask* of any branch-free select whose selector derives
 * from secret data and whose body the compiler could recognise as a no-op:
 * masked XOR/OR accumulation over a buffer, conditional swap, conditional
 * subtract.  A mask feeding a single arithmetic op is not at risk — there
 * is no loop or block worth branching around — but applying it there costs
 * nothing either.
 *
 * WHY THERE IS NO BYTE-WIDTH VARIANT
 *
 * There was one — `ama_ct_value_barrier_u8` — and it never had a caller.
 * It shipped alongside the u64 form on the assumption that a byte-width
 * masked accumulate would want the same treatment, and four comments in
 * this repository then went on to name *it* as the construction protecting
 * GHASH, which has only ever used the u64 form.  An unused symbol that the
 * surrounding prose describes as load-bearing is worse than no symbol at
 * all, so it is gone and those comments now name what the code calls.
 *
 * The one byte-width masked accumulate in the tree is the AES S-box scan in
 * ama_aes_bitsliced.c.  This comment used to say it "must NOT be barriered":
 * that the vectorised form was worth ~14x, and that a barrier would trade it
 * "for protection against a transformation the compiler has no reason to
 * make".  Corrected 2026-12-05 (AGENTS.md section 6.6): the compiler makes
 * it.  With the loop not vectorised, clang 18.1 at -O2 and -O3 compiled the
 * scan to a compare of the key byte with the index, a branch on the result
 * and a table read taken only when they are equal -- in the single-byte scan
 * and in every copy the key expansion inlines -- and compiled the
 * sixteen-wide form to compare-and-branch per state byte.  The default build
 * had no such branch only because its loops were vectorised, which is the
 * reliance on "which optimizer happens to be in use" this file exists to
 * refuse.  The scan's mask now goes through the u32 barrier below, and the
 * sixteen-wide form is written with SSE2 intrinsics where the target has
 * them, so the vector code is stated and not left to a cost model; the
 * speed-up that earlier paragraph defended is kept on x86-64 and was never
 * available on AArch64, whose portable sources are -mgeneral-regs-only.
 *
 * HOW THE SITES ARE FOUND
 * Not by reading.  The secret-operand gate (tools/check_ct_operand.py,
 * dudect.yml) runs a build made with AMA_CT_ADVERSARIAL_CODEGEN, in which a
 * select the compiler formed from a mask is a conditional jump and one that
 * depends on a secret is a Memcheck report.  On x86-64 that is clang with no
 * vectoriser and every CMOV converted to a branch; its first run on this
 * tree (2026-12-05) failed 11 of the gate's 25 targets on 119 sites in 13
 * functions: the S-box scan and SubBytes, ML-DSA's Decompose and its eta
 * range gate, ML-KEM's conditional subtraction of q, Poly1305's final
 * reduction, the secp256k1 and X25519 zero tests, and Argon2's
 * reference-index wrap.  On AArch64 it is clang with its select
 * optimisation told that a branch is never mispredicted, which named two
 * more that the x86-64 build cannot: the base64 encoder's range masks
 * (branches in the default AArch64 clang build, with no flag) and ML-DSA's
 * conditional add of q.  Each mask named here is one of those.
 *
 * WHERE THE BARRIER GOES
 * On the mask as it is used, after it is widened -- not on the value it was
 * computed from.  ama_base64.c had the barrier on the pre-shift value of its
 * range test, `barrier(x) >> 31`, and then built the mask as `0 - that`:
 * the compiler could not see how x was computed, but it could see that the
 * result was the sign of something, and `sign(y) & value` is the select
 * `y < 0 ? value : 0`.  It branched on y.  A barrier hides what is behind
 * it and nothing in front of it.
 * Verify, do not assume: after touching such code, disassemble the object
 * and confirm the only branches inside the routine are loop control.
 * tools/check_ghash_constant_time.py does the equivalent for GHASH without
 * needing a disassembler, by comparing retired instruction counts across key
 * classes under callgrind.
 */
#ifndef AMA_CT_BARRIER_H
#define AMA_CT_BARRIER_H

#include <stdint.h>

/**
 * @brief Return @p v, opaquely, so the optimizer cannot reason about its value.
 *
 * Word width is where this matters: a 64-bit masked accumulate is a big
 * enough block for the optimizer to notice it can be skipped.
 *
 * @param v Value to launder (typically an all-zero / all-ones select mask).
 * @return  Exactly @p v.
 */
static inline uint64_t ama_ct_value_barrier_u64(uint64_t v) {
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(v));
    return v;
#else
    /* MSVC and any other toolchain without GNU inline asm.  A volatile
     * round-trip is a weaker barrier than the register constraint above —
     * it forces a store/load rather than merely hiding the value's range —
     * but it is the portable construction, and it likewise denies the
     * optimizer the constant-range fact the branch-conversion needs. */
    volatile uint64_t opaque = v;
    return opaque;
#endif
}

/**
 * @brief Return @p v, opaquely, from a general-purpose register.
 *
 * The 32-bit form has a different job from the select-mask use above: it
 * keeps a SECRET scalar loop scalar.  Under the register constraint the
 * value cannot be lifted into a vector lane, so the loop cannot be
 * auto-vectorised -- which is the point where the loop's lane narrowing,
 * extraction or masking would otherwise be emitted as FP-domain shuffles
 * (SHUFPS, MOVHLPS, MOVMSKPS ...) that Intel's Data Operand Independent
 * Timing list does not include.  tools/check_ct_operand.py
 * measures every such site.  Callers: kyber_compress_d_impl and the secret
 * decode/encode loops of src/c/ama_kyber.c, enc6 in src/c/ama_base64.c.
 *
 * It is also a select-mask barrier, as the u64 form is, wherever the mask is
 * 32 bits or narrower: the AES S-box scan, ML-DSA's Decompose, ML-KEM's
 * csubq.  A loop that must stay vector code for speed is written with
 * intrinsics (aes_subbytes_consttime) rather than left unbarriered for the
 * auto-vectoriser.
 */
static inline uint32_t ama_ct_value_barrier_u32(uint32_t v) {
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(v));
    return v;
#else
    volatile uint32_t opaque = v;
    return opaque;
#endif
}

#endif /* AMA_CT_BARRIER_H */
