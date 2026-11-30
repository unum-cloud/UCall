/**
 *  @file src/crypto_mlkem768_powervsx.cpp
 *  @author Ash Vardanian
 *  @date November 30, 2026
 *  @brief The Power ML-KEM-768 kit: mlkem-native over its ppc64le VSX arithmetic backend.
 */
#include <cstdint> // `std::uint8_t`

#include <mlkem_native.h> // `unum_ucall_mlkem_powervsx_keypair_derand`, `_enc_derand` and `_dec`

#include "ucall/tunnel/mlkem768.hpp"

namespace unum::ucall {

using tunnel::mlkem768_ciphertext_size_k;
using tunnel::mlkem768_private_size_k;
using tunnel::mlkem768_public_size_k;
using tunnel::mlkem768_seed_size_k;
using tunnel::mlkem768_shared_size_k;
using util::byte_t;
using util::elements_of;
using util::span;

void tunnel::mlkem768_generate_powervsx(span<byte_t, mlkem768_public_size_k> public_key,
                                        span<byte_t, mlkem768_private_size_k> private_key,
                                        span<byte_t const, mlkem768_seed_size_k> seed) noexcept {
    // Key generation fails only on allocation or the pairwise self-test, both disabled here.
    [[maybe_unused]] int const generated = unum_ucall_mlkem_powervsx_keypair_derand(
        elements_of<std::uint8_t>(span<byte_t>(public_key)).data(),
        elements_of<std::uint8_t>(span<byte_t>(private_key)).data(), elements_of<std::uint8_t>(seed).data());
}

bool tunnel::mlkem768_encapsulate_powervsx(span<byte_t, mlkem768_ciphertext_size_k> ciphertext,
                                           span<byte_t, mlkem768_shared_size_k> shared,
                                           span<byte_t const, mlkem768_public_size_k> public_key,
                                           span<byte_t const, mlkem768_shared_size_k> coins) noexcept {
    return unum_ucall_mlkem_powervsx_enc_derand(elements_of<std::uint8_t>(span<byte_t>(ciphertext)).data(),
                                                elements_of<std::uint8_t>(span<byte_t>(shared)).data(),
                                                elements_of<std::uint8_t>(public_key).data(),
                                                elements_of<std::uint8_t>(coins).data()) == 0;
}

bool tunnel::mlkem768_decapsulate_powervsx(span<byte_t, mlkem768_shared_size_k> shared,
                                           span<byte_t const, mlkem768_ciphertext_size_k> ciphertext,
                                           span<byte_t const, mlkem768_private_size_k> private_key) noexcept {
    return unum_ucall_mlkem_powervsx_dec(elements_of<std::uint8_t>(span<byte_t>(shared)).data(),
                                         elements_of<std::uint8_t>(ciphertext).data(),
                                         elements_of<std::uint8_t>(private_key).data()) == 0;
}

} // namespace unum::ucall
