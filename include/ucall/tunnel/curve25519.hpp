/**
 *  @file include/ucall/tunnel/curve25519.hpp
 *  @author Ash Vardanian
 *  @date August 4, 2026
 *  @brief Curve25519 scalar multiplication, the one Noise primitive with no home elsewhere.
 *
 *  @section Why Vendored
 *
 *  AES-256-GCM and SHA-256 belong in StringZilla - they are byte-stream transforms with the same
 *  hardware-dispatch story as everything else there. Curve25519 is not. A field element is one
 *  255-bit number spread across five or four limbs with carries flowing between them, which is a
 *  serial dependency chain rather than the lane-parallel work a string library is built for. It is
 *  also the one primitive where the compiler must be held back rather than let loose: a
 *  secret-dependent branch or table index here is a key-recovery bug, so the implementation needs
 *  constant-time discipline that sits badly beside code compiled for maximum throughput.
 *
 *  So each kit lives in one translation unit rather than a dependency, with the field arithmetic
 *  transcribed from a machine-verified implementation - fiat-crypto's generated C comes with a
 *  proof of both functional correctness and constant-time behaviour, and is what BoringSSL and NSS
 *  ship. A subtly wrong field multiply still produces a shared secret that looks random.
 *
 *  @section x25519_kits Kits
 *
 *  Three kits, selected by CPU class like every other. @c serial_x25519_kit_t is four saturated
 *  limbs over 32×32 partial products and runs wherever this file compiles;
 *  @c haswell_x25519_kit_t is the same field over @c MULX, @c ADC and @c SBB chains, and
 *  @c neon_x25519_kit_t is the same field again over @c UMULH and @c ADCS chains, its add,
 *  subtract, multiply and square in assembly, or five radix-51 limbs under MSVC, which parses no
 *  GNU assembly. Each builds apart from the class units, so their throughput flags never reach a
 *  constant-time kernel.
 *
 *  @section Cost
 *
 *  One scalar multiplication is on the order of 100'000 cycles, and a Noise XX handshake needs four
 *  per side. That cost is @b per @b handshake, unlike AES-GCM which is per byte, so it disappears
 *  entirely under connection reuse and dominates under connection churn. An x86-64 path compiled to
 *  @c MULX carry chains ships as @c haswell_x25519_kit_t, selected by CPU class. The remaining
 *  levers, worth measuring before pulling: the hand-scheduled @c ADCX / @c ADOX dual-chain assembly
 *  BoringSSL ships, which no compiler synthesizes from C, then batching independent handshakes
 *  across AVX-512IFMA lanes.
 */
#pragma once

#include <cstdint> // `std::uint8_t`

#include "ucall/utilities/types.hpp" // `span`, `byte_t`

namespace unum::ucall::tunnel {

using utilities::byte_t;
using utilities::span;

/** Length of a Curve25519 scalar, public key, or shared secret, in bytes. */
static constexpr std::size_t x25519_key_size_k = 32;

/**
 *  @brief Computes @p out = @p scalar * @p point on Curve25519, per RFC 7748 §5, in the serial kit.
 *  @param[out] out The 32-byte result. For key generation this is a public key; for Diffie-Hellman
 *      it is the shared secret.
 *  @param[in] scalar The 32-byte secret scalar. Clamped internally, so callers may pass raw random
 *      bytes.
 *  @param[in] point The 32-byte u-coordinate of the peer's point.
 *  @return False when the result is the all-zero value, which indicates a small-order input point
 *      and must abort the handshake rather than continue with a known secret.
 *
 *  @warning Must execute in time independent of @p scalar. Any implementation swapped in here has
 *      to preserve that - it is the whole reason this primitive is isolated.
 */
[[nodiscard]] bool x25519_multiply_serial(        //
    span<byte_t, x25519_key_size_k> out,          //
    span<byte_t const, x25519_key_size_k> scalar, //
    span<byte_t const, x25519_key_size_k> point) noexcept;

/** The @c x25519_multiply_serial contract in the Haswell kit, which needs BMI2. */
[[nodiscard]] bool x25519_multiply_haswell(       //
    span<byte_t, x25519_key_size_k> out,          //
    span<byte_t const, x25519_key_size_k> scalar, //
    span<byte_t const, x25519_key_size_k> point) noexcept;

/** The @c x25519_multiply_serial contract in the NEON kit. */
[[nodiscard]] bool x25519_multiply_neon(          //
    span<byte_t, x25519_key_size_k> out,          //
    span<byte_t const, x25519_key_size_k> scalar, //
    span<byte_t const, x25519_key_size_k> point) noexcept;

/**
 *  @brief The fixed-base comb a server or client builds once: row r holds j × 256^r × B for
 *      j = 1..8, each as canonical (y + x, y - x, 2dxy) on the Edwards twin of Curve25519.
 *
 *  Signed 4-bit digits reach ±8, two digits share a row, and a row is one byte of scalar, so the
 *  table is 32 × 8 × 3 × 32 bytes, 24 KiB, whatever limbs a kit's field uses.
 */
struct x25519_fixed_base_t {
    static constexpr std::size_t rows_k = x25519_key_size_k;
    static constexpr std::size_t multiples_k = 8;
    static constexpr std::size_t coordinates_k = 3;
    std::uint8_t entries[rows_k][multiples_k][coordinates_k][x25519_key_size_k];
};

/** Fills @p table for the serial kit's field. */
void x25519_fixed_base_build_serial(x25519_fixed_base_t& table) noexcept;

/** Fills @p table for the Haswell kit's field. */
void x25519_fixed_base_build_haswell(x25519_fixed_base_t& table) noexcept;

/** Fills @p table for the NEON kit's field. */
void x25519_fixed_base_build_neon(x25519_fixed_base_t& table) noexcept;

/**
 *  @brief Computes the public key @p out of the clamped @p scalar from @p table, in the serial
 *      kit, equal to what @c x25519_multiply_serial gives against the base point u = 9.
 *  @warning Must execute in time independent of @p scalar: every row is scanned whole.
 */
void x25519_multiply_base_serial(                 //
    span<byte_t, x25519_key_size_k> out,          //
    span<byte_t const, x25519_key_size_k> scalar, //
    x25519_fixed_base_t const& table) noexcept;

/** The @c x25519_multiply_base_serial contract in the Haswell kit. */
void x25519_multiply_base_haswell(                //
    span<byte_t, x25519_key_size_k> out,          //
    span<byte_t const, x25519_key_size_k> scalar, //
    x25519_fixed_base_t const& table) noexcept;

/** The @c x25519_multiply_base_serial contract in the NEON kit. */
void x25519_multiply_base_neon(                   //
    span<byte_t, x25519_key_size_k> out,          //
    span<byte_t const, x25519_key_size_k> scalar, //
    x25519_fixed_base_t const& table) noexcept;

/** A kit that derives public keys from a fixed-base table it builds. */
template <typename x25519_kit_type_>
concept a_fixed_base_x25519_kit = requires(span<byte_t, x25519_key_size_k> out,
                                           span<byte_t const, x25519_key_size_k> scalar, x25519_fixed_base_t& table) {
    x25519_kit_type_::build_base(table);
    x25519_kit_type_::multiply_base(out, scalar, table);
};

/**
 *  @brief Derives the public key matching @p scalar, multiplying by the standard base point.
 *  @param[out] out The 32-byte public key.
 *  @param[in] scalar The 32-byte secret scalar.
 */
template <typename x25519_kit_type_>
inline static void x25519_derive_public( //
    span<byte_t, x25519_key_size_k> out, //
    span<byte_t const, x25519_key_size_k> scalar) noexcept {
    static constexpr byte_t base_point_k[x25519_key_size_k] = {byte_t {9}};
    // The standard base point has prime order, so a clamped scalar never maps it to zero.
    [[maybe_unused]] bool const nonzero = x25519_kit_type_::multiply(out, scalar, std::span {base_point_k});
}

/** The same key from the owner's @p fixed_base table when it has one, else through the ladder. */
template <typename x25519_kit_type_>
inline static void x25519_derive_public(          //
    span<byte_t, x25519_key_size_k> out,          //
    span<byte_t const, x25519_key_size_k> scalar, //
    x25519_fixed_base_t const* fixed_base) noexcept {
    if constexpr (a_fixed_base_x25519_kit<x25519_kit_type_>)
        if (fixed_base) return x25519_kit_type_::multiply_base(out, scalar, *fixed_base);
    x25519_derive_public<x25519_kit_type_>(out, scalar);
}

} // namespace unum::ucall::tunnel
