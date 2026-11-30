/**
 *  @file src/secure_tunnel.cpp
 *  @author Ash Vardanian
 *  @date August 9, 2026
 *  @brief Key generation shared by the tunnel's capability specializations.
 */
#include "ucall/tunnel/crypto.hpp" // `system_entropy_kit_t`, `secure_tunnel_generate_keypair`

#include "lib.hpp" // `host_verbs`

namespace unum::ucall {

tunnel::secure_tunnel_fault_t tunnel::secure_tunnel_generate_keypair(
    span<byte_t, secure_tunnel_key_size_k> private_half, span<byte_t, secure_tunnel_key_size_k> public_half) noexcept {
    if (secure_tunnel_fault_t const fault = system_entropy_kit_t::fill(private_half);
        fault != secure_tunnel_fault_t::none_k)
        return fault;
    host_verbs().derive_public(public_half, private_half);
    return secure_tunnel_fault_t::none_k;
}

} // namespace unum::ucall
