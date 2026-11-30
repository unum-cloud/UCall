/**
 *  @file include/ucall/tunnel/mlkem768.hpp
 *  @author Ash Vardanian
 *  @date November 30, 2026
 *  @brief ML-KEM-768 key generation, encapsulation and decapsulation per CPU rung, FIPS 203.
 *
 *  Each rung is mlkem-native compiled unmodified under that rung's arithmetic and Keccak backend,
 *  with its symbols under its own prefix, plus one wrapper unit. mlkem-native's HOL-Light proofs
 *  cover functional correctness and constant time for its AArch64 and x86-64 assembly, and CBMC
 *  covers its C. The ppc64le and riscv64 backends need POWER8 VSX and RVV 1.0, and the RVV number
 *  theoretic transform is native only at a 256-bit vector length, falling back to C elsewhere.
 *
 *  Only the deterministic FIPS 203 entry points are exposed: the caller draws the seed and coins,
 *  so a test can replay published vectors and the tunnel keeps one entropy source.
 *
 *  @see mlkem-native v2.1.0: https://github.com/pq-code-package/mlkem-native/tree/v2.1.0
 */
#pragma once

#include <cstddef> // `std::size_t`

#include <stringzilla/types.h> // `STRINGZILLA_TARGET_HASWELL` and the other rung gates

#include "ucall/utilities/types.hpp" // `span`, `byte_t`

namespace unum::ucall::tunnel {

using utilities::byte_t;
using utilities::span;

/** Encapsulation key length, FIPS 203 Table 3. */
static constexpr std::size_t mlkem768_public_size_k = 1184;

/** Decapsulation key length, FIPS 203 Table 3. */
static constexpr std::size_t mlkem768_private_size_k = 2400;

/** Ciphertext length, FIPS 203 Table 3. */
static constexpr std::size_t mlkem768_ciphertext_size_k = 1088;

/** Shared secret length, also the length of encapsulation coins. */
static constexpr std::size_t mlkem768_shared_size_k = 32;

/** Key generation seed length, the concatenated @c d and @c z of FIPS 203 Algorithm 16. */
static constexpr std::size_t mlkem768_seed_size_k = 64;

/** FIPS 203 ML-KEM.KeyGen_internal from the 64-byte seed @b (d,z), in the serial kit. */
void mlkem768_generate_serial(span<byte_t, mlkem768_public_size_k> public_key,
                              span<byte_t, mlkem768_private_size_k> private_key,
                              span<byte_t const, mlkem768_seed_size_k> seed) noexcept;

/** FIPS 203 ML-KEM.Encaps_internal with 32 bytes of @p coins, in the serial kit; false when
 *  @p public_key fails the modulus check. */
[[nodiscard]] bool mlkem768_encapsulate_serial(span<byte_t, mlkem768_ciphertext_size_k> ciphertext,
                                               span<byte_t, mlkem768_shared_size_k> shared,
                                               span<byte_t const, mlkem768_public_size_k> public_key,
                                               span<byte_t const, mlkem768_shared_size_k> coins) noexcept;

/** FIPS 203 ML-KEM.Decaps, in the serial kit; false only when @p private_key fails its own hash
 *  check. A tampered @p ciphertext yields the implicit-rejection secret and true. */
[[nodiscard]] bool mlkem768_decapsulate_serial(span<byte_t, mlkem768_shared_size_k> shared,
                                               span<byte_t const, mlkem768_ciphertext_size_k> ciphertext,
                                               span<byte_t const, mlkem768_private_size_k> private_key) noexcept;

#if STRINGZILLA_TARGET_HASWELL

/** The @c mlkem768_generate_serial contract over AVX2 arithmetic and Keccak. */
void mlkem768_generate_haswell(span<byte_t, mlkem768_public_size_k> public_key,
                               span<byte_t, mlkem768_private_size_k> private_key,
                               span<byte_t const, mlkem768_seed_size_k> seed) noexcept;

/** The @c mlkem768_encapsulate_serial contract over AVX2 arithmetic and Keccak. */
[[nodiscard]] bool mlkem768_encapsulate_haswell(span<byte_t, mlkem768_ciphertext_size_k> ciphertext,
                                                span<byte_t, mlkem768_shared_size_k> shared,
                                                span<byte_t const, mlkem768_public_size_k> public_key,
                                                span<byte_t const, mlkem768_shared_size_k> coins) noexcept;

/** The @c mlkem768_decapsulate_serial contract over AVX2 arithmetic and Keccak. */
[[nodiscard]] bool mlkem768_decapsulate_haswell(span<byte_t, mlkem768_shared_size_k> shared,
                                                span<byte_t const, mlkem768_ciphertext_size_k> ciphertext,
                                                span<byte_t const, mlkem768_private_size_k> private_key) noexcept;
#endif // STRINGZILLA_TARGET_HASWELL

#if STRINGZILLA_TARGET_NEON

/** The @c mlkem768_generate_serial contract over AArch64 arithmetic and Keccak. */
void mlkem768_generate_neon(span<byte_t, mlkem768_public_size_k> public_key,
                            span<byte_t, mlkem768_private_size_k> private_key,
                            span<byte_t const, mlkem768_seed_size_k> seed) noexcept;

/** The @c mlkem768_encapsulate_serial contract over AArch64 arithmetic and Keccak. */
[[nodiscard]] bool mlkem768_encapsulate_neon(span<byte_t, mlkem768_ciphertext_size_k> ciphertext,
                                             span<byte_t, mlkem768_shared_size_k> shared,
                                             span<byte_t const, mlkem768_public_size_k> public_key,
                                             span<byte_t const, mlkem768_shared_size_k> coins) noexcept;

/** The @c mlkem768_decapsulate_serial contract over AArch64 arithmetic and Keccak. */
[[nodiscard]] bool mlkem768_decapsulate_neon(span<byte_t, mlkem768_shared_size_k> shared,
                                             span<byte_t const, mlkem768_ciphertext_size_k> ciphertext,
                                             span<byte_t const, mlkem768_private_size_k> private_key) noexcept;
#endif // STRINGZILLA_TARGET_NEON

#if STRINGZILLA_TARGET_POWERVSX

/** The @c mlkem768_generate_serial contract over POWER8 VSX arithmetic. */
void mlkem768_generate_powervsx(span<byte_t, mlkem768_public_size_k> public_key,
                                span<byte_t, mlkem768_private_size_k> private_key,
                                span<byte_t const, mlkem768_seed_size_k> seed) noexcept;

/** The @c mlkem768_encapsulate_serial contract over POWER8 VSX arithmetic. */
[[nodiscard]] bool mlkem768_encapsulate_powervsx(span<byte_t, mlkem768_ciphertext_size_k> ciphertext,
                                                 span<byte_t, mlkem768_shared_size_k> shared,
                                                 span<byte_t const, mlkem768_public_size_k> public_key,
                                                 span<byte_t const, mlkem768_shared_size_k> coins) noexcept;

/** The @c mlkem768_decapsulate_serial contract over POWER8 VSX arithmetic. */
[[nodiscard]] bool mlkem768_decapsulate_powervsx(span<byte_t, mlkem768_shared_size_k> shared,
                                                 span<byte_t const, mlkem768_ciphertext_size_k> ciphertext,
                                                 span<byte_t const, mlkem768_private_size_k> private_key) noexcept;
#endif // STRINGZILLA_TARGET_POWERVSX

#if STRINGZILLA_TARGET_RVV

/** The @c mlkem768_generate_serial contract over RVV 1.0 arithmetic. */
void mlkem768_generate_rvv(span<byte_t, mlkem768_public_size_k> public_key,
                           span<byte_t, mlkem768_private_size_k> private_key,
                           span<byte_t const, mlkem768_seed_size_k> seed) noexcept;

/** The @c mlkem768_encapsulate_serial contract over RVV 1.0 arithmetic. */
[[nodiscard]] bool mlkem768_encapsulate_rvv(span<byte_t, mlkem768_ciphertext_size_k> ciphertext,
                                            span<byte_t, mlkem768_shared_size_k> shared,
                                            span<byte_t const, mlkem768_public_size_k> public_key,
                                            span<byte_t const, mlkem768_shared_size_k> coins) noexcept;

/** The @c mlkem768_decapsulate_serial contract over RVV 1.0 arithmetic. */
[[nodiscard]] bool mlkem768_decapsulate_rvv(span<byte_t, mlkem768_shared_size_k> shared,
                                            span<byte_t const, mlkem768_ciphertext_size_k> ciphertext,
                                            span<byte_t const, mlkem768_private_size_k> private_key) noexcept;
#endif // STRINGZILLA_TARGET_RVV

} // namespace unum::ucall::tunnel
