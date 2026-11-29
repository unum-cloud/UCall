/**
 *  @file src/crypto_x25519_serial.cpp
 *  @author Ash Vardanian
 *  @date August 4, 2026
 *  @brief The serial X25519 kit: saturated limbs over 32×32 partial products.
 */
#include "crypto_x25519.hpp"

namespace unum::ucall {

/** Names this unit's instantiation of the portable words apart from the test's and radix-51's. */
struct serial_unit_t {};
using serial_field_t = field_saturated<serial_words<serial_unit_t>>;

bool tunnel::x25519_multiply_serial(span<byte_t, x25519_key_size_k> out, span<byte_t const, x25519_key_size_k> scalar,
                                    span<byte_t const, x25519_key_size_k> point) noexcept {
    return scalar_multiply_through<serial_field_t>(out, scalar, point);
}

void tunnel::x25519_fixed_base_build_serial(x25519_fixed_base_t& table) noexcept {
    fixed_base_build<serial_field_t>(table);
}

void tunnel::x25519_multiply_base_serial(span<byte_t, x25519_key_size_k> out,
                                         span<byte_t const, x25519_key_size_k> scalar,
                                         x25519_fixed_base_t const& table) noexcept {
    fixed_base_multiply<serial_field_t>(out, scalar, table);
}

} // namespace unum::ucall
