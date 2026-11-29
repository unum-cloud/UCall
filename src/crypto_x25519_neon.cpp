/**
 *  @file src/crypto_x25519_neon.cpp
 *  @author Ash Vardanian
 *  @date August 4, 2026
 *  @brief The Arm X25519 kit: saturated limbs over @c UMULH with @c ADCS chains.
 *
 *  It runs no vector instruction. It sits on the NEON rung because that rung is every Arm64 core,
 *  and its flags reach this unit alone. Four 64-bit limbs take 16 partial products per multiply
 *  against radix-51's 25, and Clang fuses the C carries below into flag chains.
 *
 *  GCC does not: through 16.2 it materializes every such carry with @c CSET, so add, subtract,
 *  multiply and square, which hold nearly all of them, are each one assembly statement here for GCC
 *  and Clang alike.
 *  MSVC parses no GNU assembly and has no Arm64 add-with-carry intrinsic, so under MSVC this unit
 *  runs the radix-51 field, whose carries are shifts.
 */
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h> // `__umulh`
#endif

#include "crypto_x25519_radix51.hpp" // `field_radix51`, which includes the saturated field

namespace unum::ucall {

struct neon_words_t {
    [[gnu::always_inline]] static void fiat_mulx_u64(std::uint64_t* out1, std::uint64_t* out2, std::uint64_t arg1,
                                                     std::uint64_t arg2) noexcept {
#if defined(_MSC_VER) && !defined(__clang__)
        *out1 = arg1 * arg2, *out2 = __umulh(arg1, arg2);
#else
        *out1 = arg1 * arg2;
        __asm__("umulh %x0, %x1, %x2" : "=r"(*out2) : "r"(arg1), "r"(arg2));
#endif
    }

    /** Two adds and two compares, which Clang fuses into one @c ADCS on the chain's flags. */
    [[gnu::always_inline]] static void fiat_addcarryx_u64(std::uint64_t* out1, fiat_25519_uint1_t* out2,
                                                          fiat_25519_uint1_t arg1, std::uint64_t arg2,
                                                          std::uint64_t arg3) noexcept {
        std::uint64_t const summed = arg2 + arg3, carried_in = summed + arg1;
        *out1 = carried_in, *out2 = (summed < arg2) | (carried_in < summed);
    }

    /** The subtracting twin, fused into one @c SBCS. */
    [[gnu::always_inline]] static void fiat_subborrowx_u64(std::uint64_t* out1, fiat_25519_uint1_t* out2,
                                                           fiat_25519_uint1_t arg1, std::uint64_t arg2,
                                                           std::uint64_t arg3) noexcept {
        std::uint64_t const differenced = arg2 - arg3, carried_in = differenced - arg1;
        *out1 = carried_in, *out2 = (arg2 < arg3) | (differenced < arg1);
    }
#if !defined(_MSC_VER) || defined(__clang__)

    /** Four-limb sum; a carry past 2^256 adds back 38, twice at most. */
    [[gnu::always_inline]] static void field_add(std::uint64_t out[4], std::uint64_t const first[4],
                                                 std::uint64_t const second[4]) noexcept {
        std::uint64_t r0, r1, r2, r3, folded, carried;
        __asm__("adds  %[r0], %[a0], %[b0]\n\t"            //
                "adcs  %[r1], %[a1], %[b1]\n\t"            //
                "adcs  %[r2], %[a2], %[b2]\n\t"            //
                "adcs  %[r3], %[a3], %[b3]\n\t"            //
                "mov   %[folded], #38\n\t"                 //
                "csel  %[carried], %[folded], xzr, cs\n\t" //
                "adds  %[r0], %[r0], %[carried]\n\t"       //
                "adcs  %[r1], %[r1], xzr\n\t"              //
                "adcs  %[r2], %[r2], xzr\n\t"              //
                "adcs  %[r3], %[r3], xzr\n\t"              //
                "csel  %[carried], %[folded], xzr, cs\n\t" //
                "add   %[r0], %[r0], %[carried]"
                : [r0] "=&r"(r0), [r1] "=&r"(r1), [r2] "=&r"(r2), [r3] "=&r"(r3), [folded] "=&r"(folded),
                  [carried] "=&r"(carried)
                : [a0] "r"(first[0]), [a1] "r"(first[1]), [a2] "r"(first[2]), [a3] "r"(first[3]), [b0] "r"(second[0]),
                  [b1] "r"(second[1]), [b2] "r"(second[2]), [b3] "r"(second[3])
                : "cc");
        out[0] = r0, out[1] = r1, out[2] = r2, out[3] = r3;
    }

    /** Four-limb difference; an underflow below zero takes 38 away, twice at most. */
    [[gnu::always_inline]] static void field_subtract(std::uint64_t out[4], std::uint64_t const first[4],
                                                      std::uint64_t const second[4]) noexcept {
        std::uint64_t r0, r1, r2, r3, folded, underflowed;
        __asm__("subs  %[r0], %[a0], %[b0]\n\t"                //
                "sbcs  %[r1], %[a1], %[b1]\n\t"                //
                "sbcs  %[r2], %[a2], %[b2]\n\t"                //
                "sbcs  %[r3], %[a3], %[b3]\n\t"                //
                "mov   %[folded], #38\n\t"                     //
                "csel  %[underflowed], %[folded], xzr, cc\n\t" //
                "subs  %[r0], %[r0], %[underflowed]\n\t"       //
                "sbcs  %[r1], %[r1], xzr\n\t"                  //
                "sbcs  %[r2], %[r2], xzr\n\t"                  //
                "sbcs  %[r3], %[r3], xzr\n\t"                  //
                "csel  %[underflowed], %[folded], xzr, cc\n\t" //
                "sub   %[r0], %[r0], %[underflowed]"
                : [r0] "=&r"(r0), [r1] "=&r"(r1), [r2] "=&r"(r2), [r3] "=&r"(r3), [folded] "=&r"(folded),
                  [underflowed] "=&r"(underflowed)
                : [a0] "r"(first[0]), [a1] "r"(first[1]), [a2] "r"(first[2]), [a3] "r"(first[3]), [b0] "r"(second[0]),
                  [b1] "r"(second[1]), [b2] "r"(second[2]), [b3] "r"(second[3])
                : "cc");
        out[0] = r0, out[1] = r1, out[2] = r2, out[3] = r3;
    }

    /** 16 products by rows, then 2^256 ≡ 38 folds the high half, every carry kept in flags. */
    [[gnu::always_inline]] static void field_multiply(std::uint64_t out[4], std::uint64_t const first[4],
                                                      std::uint64_t const second[4]) noexcept {
        std::uint64_t r0, r1, r2, r3, r4, r5, r6, r7, t0, t1, t2, t3;
        __asm__("mul   %[r0], %[a0], %[b0]\n\t" //
                "umulh %[r1], %[a0], %[b0]\n\t" //
                "mul   %[t0], %[a0], %[b1]\n\t" //
                "umulh %[r2], %[a0], %[b1]\n\t" //
                "mul   %[t1], %[a0], %[b2]\n\t" //
                "umulh %[r3], %[a0], %[b2]\n\t" //
                "mul   %[t2], %[a0], %[b3]\n\t" //
                "umulh %[r4], %[a0], %[b3]\n\t" //
                "adds  %[r1], %[r1], %[t0]\n\t" //
                "adcs  %[r2], %[r2], %[t1]\n\t" //
                "adcs  %[r3], %[r3], %[t2]\n\t" //
                "adc   %[r4], %[r4], xzr\n\t"   //
                // Row a1 at limb 1: low halves into r1..r4, then high halves into r2..r5.
                "mul   %[t0], %[a1], %[b0]\n\t" //
                "mul   %[t1], %[a1], %[b1]\n\t" //
                "mul   %[t2], %[a1], %[b2]\n\t" //
                "mul   %[t3], %[a1], %[b3]\n\t" //
                "adds  %[r1], %[r1], %[t0]\n\t" //
                "adcs  %[r2], %[r2], %[t1]\n\t" //
                "adcs  %[r3], %[r3], %[t2]\n\t" //
                "adcs  %[r4], %[r4], %[t3]\n\t" //
                "adc   %[r5], xzr, xzr\n\t"     //
                "umulh %[t0], %[a1], %[b0]\n\t" //
                "umulh %[t1], %[a1], %[b1]\n\t" //
                "umulh %[t2], %[a1], %[b2]\n\t" //
                "umulh %[t3], %[a1], %[b3]\n\t" //
                "adds  %[r2], %[r2], %[t0]\n\t" //
                "adcs  %[r3], %[r3], %[t1]\n\t" //
                "adcs  %[r4], %[r4], %[t2]\n\t" //
                "adc   %[r5], %[r5], %[t3]\n\t" //
                // Row a2 at limb 2, into r2..r6.
                "mul   %[t0], %[a2], %[b0]\n\t" //
                "mul   %[t1], %[a2], %[b1]\n\t" //
                "mul   %[t2], %[a2], %[b2]\n\t" //
                "mul   %[t3], %[a2], %[b3]\n\t" //
                "adds  %[r2], %[r2], %[t0]\n\t" //
                "adcs  %[r3], %[r3], %[t1]\n\t" //
                "adcs  %[r4], %[r4], %[t2]\n\t" //
                "adcs  %[r5], %[r5], %[t3]\n\t" //
                "adc   %[r6], xzr, xzr\n\t"     //
                "umulh %[t0], %[a2], %[b0]\n\t" //
                "umulh %[t1], %[a2], %[b1]\n\t" //
                "umulh %[t2], %[a2], %[b2]\n\t" //
                "umulh %[t3], %[a2], %[b3]\n\t" //
                "adds  %[r3], %[r3], %[t0]\n\t" //
                "adcs  %[r4], %[r4], %[t1]\n\t" //
                "adcs  %[r5], %[r5], %[t2]\n\t" //
                "adc   %[r6], %[r6], %[t3]\n\t" //
                // Row a3 at limb 3, into r3..r7.
                "mul   %[t0], %[a3], %[b0]\n\t" //
                "mul   %[t1], %[a3], %[b1]\n\t" //
                "mul   %[t2], %[a3], %[b2]\n\t" //
                "mul   %[t3], %[a3], %[b3]\n\t" //
                "adds  %[r3], %[r3], %[t0]\n\t" //
                "adcs  %[r4], %[r4], %[t1]\n\t" //
                "adcs  %[r5], %[r5], %[t2]\n\t" //
                "adcs  %[r6], %[r6], %[t3]\n\t" //
                "adc   %[r7], xzr, xzr\n\t"     //
                "umulh %[t0], %[a3], %[b0]\n\t" //
                "umulh %[t1], %[a3], %[b1]\n\t" //
                "umulh %[t2], %[a3], %[b2]\n\t" //
                "umulh %[t3], %[a3], %[b3]\n\t" //
                "adds  %[r4], %[r4], %[t0]\n\t" //
                "adcs  %[r5], %[r5], %[t1]\n\t" //
                "adcs  %[r6], %[r6], %[t2]\n\t" //
                "adc   %[r7], %[r7], %[t3]\n\t" //
                // r4..r7 × 38 into limbs 0..4; the top word stays at most 40.
                "mov   %[t3], #38\n\t"          //
                "mul   %[t0], %[r4], %[t3]\n\t" //
                "umulh %[r4], %[r4], %[t3]\n\t" //
                "mul   %[t1], %[r5], %[t3]\n\t" //
                "umulh %[r5], %[r5], %[t3]\n\t" //
                "mul   %[t2], %[r6], %[t3]\n\t" //
                "umulh %[r6], %[r6], %[t3]\n\t" //
                "adds  %[r0], %[r0], %[t0]\n\t" //
                "adcs  %[r1], %[r1], %[t1]\n\t" //
                "adcs  %[r2], %[r2], %[t2]\n\t" //
                "mul   %[t0], %[r7], %[t3]\n\t" //
                "umulh %[r7], %[r7], %[t3]\n\t" //
                "adcs  %[r3], %[r3], %[t0]\n\t" //
                "adc   %[r7], %[r7], xzr\n\t"   //
                "adds  %[r1], %[r1], %[r4]\n\t" //
                "adcs  %[r2], %[r2], %[r5]\n\t" //
                "adcs  %[r3], %[r3], %[r6]\n\t" //
                "adc   %[r7], %[r7], xzr\n\t"   //
                // The top word × 38 again; a last carry leaves r0 below 2^12, so 38 more fits.
                "mul   %[t0], %[r7], %[t3]\n\t"   //
                "adds  %[r0], %[r0], %[t0]\n\t"   //
                "adcs  %[r1], %[r1], xzr\n\t"     //
                "adcs  %[r2], %[r2], xzr\n\t"     //
                "adcs  %[r3], %[r3], xzr\n\t"     //
                "csel  %[t0], %[t3], xzr, cs\n\t" //
                "add   %[r0], %[r0], %[t0]"
                : [r0] "=&r"(r0), [r1] "=&r"(r1), [r2] "=&r"(r2), [r3] "=&r"(r3), [r4] "=&r"(r4), [r5] "=&r"(r5),
                  [r6] "=&r"(r6), [r7] "=&r"(r7), [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3)
                : [a0] "r"(first[0]), [a1] "r"(first[1]), [a2] "r"(first[2]), [a3] "r"(first[3]), [b0] "r"(second[0]),
                  [b1] "r"(second[1]), [b2] "r"(second[2]), [b3] "r"(second[3])
                : "cc");
        out[0] = r0, out[1] = r1, out[2] = r2, out[3] = r3;
    }

    /** Six cross products doubled plus four squares, then the same fold by 38. */
    [[gnu::always_inline]] static void field_square(std::uint64_t out[4], std::uint64_t const value[4]) noexcept {
        std::uint64_t r0, r1, r2, r3, r4, r5, r6, r7, t0, t1, t2, t3;
        __asm__(                            // Cross products a_i × a_j, i < j, into r1..r6.
            "mul   %[r1], %[a0], %[a1]\n\t" //
            "umulh %[r2], %[a0], %[a1]\n\t" //
            "mul   %[t0], %[a0], %[a2]\n\t" //
            "umulh %[r3], %[a0], %[a2]\n\t" //
            "mul   %[t1], %[a0], %[a3]\n\t" //
            "umulh %[r4], %[a0], %[a3]\n\t" //
            "adds  %[r2], %[r2], %[t0]\n\t" //
            "adcs  %[r3], %[r3], %[t1]\n\t" //
            "adc   %[r4], %[r4], xzr\n\t"   //
            "mul   %[t0], %[a1], %[a2]\n\t" //
            "umulh %[t1], %[a1], %[a2]\n\t" //
            "mul   %[t2], %[a1], %[a3]\n\t" //
            "umulh %[r5], %[a1], %[a3]\n\t" //
            "adds  %[t1], %[t1], %[t2]\n\t" //
            "adc   %[r5], %[r5], xzr\n\t"   //
            "adds  %[r3], %[r3], %[t0]\n\t" //
            "adcs  %[r4], %[r4], %[t1]\n\t" //
            "adc   %[r5], %[r5], xzr\n\t"   //
            "mul   %[t0], %[a2], %[a3]\n\t" //
            "umulh %[r6], %[a2], %[a3]\n\t" //
            "adds  %[r5], %[r5], %[t0]\n\t" //
            "adc   %[r6], %[r6], xzr\n\t"   //
            // Doubled into r1..r7.
            "adds  %[r1], %[r1], %[r1]\n\t" //
            "adcs  %[r2], %[r2], %[r2]\n\t" //
            "adcs  %[r3], %[r3], %[r3]\n\t" //
            "adcs  %[r4], %[r4], %[r4]\n\t" //
            "adcs  %[r5], %[r5], %[r5]\n\t" //
            "adcs  %[r6], %[r6], %[r6]\n\t" //
            "adc   %[r7], xzr, xzr\n\t"     //
            // The squares a_i × a_i on the diagonal.
            "mul   %[r0], %[a0], %[a0]\n\t" //
            "umulh %[t0], %[a0], %[a0]\n\t" //
            "mul   %[t1], %[a1], %[a1]\n\t" //
            "umulh %[t2], %[a1], %[a1]\n\t" //
            "adds  %[r1], %[r1], %[t0]\n\t" //
            "adcs  %[r2], %[r2], %[t1]\n\t" //
            "adcs  %[r3], %[r3], %[t2]\n\t" //
            "mul   %[t0], %[a2], %[a2]\n\t" //
            "umulh %[t1], %[a2], %[a2]\n\t" //
            "mul   %[t2], %[a3], %[a3]\n\t" //
            "umulh %[t3], %[a3], %[a3]\n\t" //
            "adcs  %[r4], %[r4], %[t0]\n\t" //
            "adcs  %[r5], %[r5], %[t1]\n\t" //
            "adcs  %[r6], %[r6], %[t2]\n\t" //
            "adc   %[r7], %[r7], %[t3]\n\t" //
            // r4..r7 × 38 into limbs 0..4; the top word stays at most 40.
            "mov   %[t3], #38\n\t"          //
            "mul   %[t0], %[r4], %[t3]\n\t" //
            "umulh %[r4], %[r4], %[t3]\n\t" //
            "mul   %[t1], %[r5], %[t3]\n\t" //
            "umulh %[r5], %[r5], %[t3]\n\t" //
            "mul   %[t2], %[r6], %[t3]\n\t" //
            "umulh %[r6], %[r6], %[t3]\n\t" //
            "adds  %[r0], %[r0], %[t0]\n\t" //
            "adcs  %[r1], %[r1], %[t1]\n\t" //
            "adcs  %[r2], %[r2], %[t2]\n\t" //
            "mul   %[t0], %[r7], %[t3]\n\t" //
            "umulh %[r7], %[r7], %[t3]\n\t" //
            "adcs  %[r3], %[r3], %[t0]\n\t" //
            "adc   %[r7], %[r7], xzr\n\t"   //
            "adds  %[r1], %[r1], %[r4]\n\t" //
            "adcs  %[r2], %[r2], %[r5]\n\t" //
            "adcs  %[r3], %[r3], %[r6]\n\t" //
            "adc   %[r7], %[r7], xzr\n\t"   //
            // The top word × 38 again; a last carry leaves r0 below 2^12, so 38 more fits.
            "mul   %[t0], %[r7], %[t3]\n\t"   //
            "adds  %[r0], %[r0], %[t0]\n\t"   //
            "adcs  %[r1], %[r1], xzr\n\t"     //
            "adcs  %[r2], %[r2], xzr\n\t"     //
            "adcs  %[r3], %[r3], xzr\n\t"     //
            "csel  %[t0], %[t3], xzr, cs\n\t" //
            "add   %[r0], %[r0], %[t0]"
            : [r0] "=&r"(r0), [r1] "=&r"(r1), [r2] "=&r"(r2), [r3] "=&r"(r3), [r4] "=&r"(r4), [r5] "=&r"(r5),
              [r6] "=&r"(r6), [r7] "=&r"(r7), [t0] "=&r"(t0), [t1] "=&r"(t1), [t2] "=&r"(t2), [t3] "=&r"(t3)
            : [a0] "r"(value[0]), [a1] "r"(value[1]), [a2] "r"(value[2]), [a3] "r"(value[3])
            : "cc");
        out[0] = r0, out[1] = r1, out[2] = r2, out[3] = r3;
    }
#endif // !defined(_MSC_VER) || defined(__clang__)
};

#if defined(_MSC_VER) && !defined(__clang__)
using neon_field_t = field_radix51<neon_words_t>;
#else
using neon_field_t = field_saturated<neon_words_t>;
#endif

bool tunnel::x25519_multiply_neon(span<byte_t, x25519_key_size_k> out, span<byte_t const, x25519_key_size_k> scalar,
                                  span<byte_t const, x25519_key_size_k> point) noexcept {
    return scalar_multiply_through<neon_field_t>(out, scalar, point);
}

void tunnel::x25519_fixed_base_build_neon(x25519_fixed_base_t& table) noexcept {
    fixed_base_build<neon_field_t>(table);
}

void tunnel::x25519_multiply_base_neon(span<byte_t, x25519_key_size_k> out,
                                       span<byte_t const, x25519_key_size_k> scalar,
                                       x25519_fixed_base_t const& table) noexcept {
    fixed_base_multiply<neon_field_t>(out, scalar, table);
}

} // namespace unum::ucall
