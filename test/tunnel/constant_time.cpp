/**
 *  @file test/tunnel/constant_time.cpp
 *  @author Ash Vardanian
 *  @date November 30, 2026
 *  @brief Every handshake pattern under Valgrind with its secrets marked undefined, so a branch or
 *      a table index on any of them fails the run.
 *
 *  Runs under Memcheck with @c --error-exitcode=1, @c --vex-guest-chase=no and the suppressions of
 *  @c constant_time.supp. The statics, the pre-shared key and every byte the entropy kit hands out
 *  are tagged; each message is declassified once written, as the wire publishes it. The
 *  suppressions name the only public verdicts a secret reaches: whether a tag verified, and whether
 *  a peer point had small order.
 */
#undef NDEBUG // ! A test's oracle must stay live in every build

#include <valgrind/memcheck.h> // `VALGRIND_MAKE_MEM_UNDEFINED`, `VALGRIND_MAKE_MEM_DEFINED`, `RUNNING_ON_VALGRIND`

#include "harness.hpp"                    // `start_test_run`, `expect_true`
#include "tunnel/secure_tunnel.hpp"       // `scripted_handshake`, `scripted_entropy_kit_t`, `tunnel_modes_k`
#include "ucall/tunnel/secure_tunnel.hpp" // `secure_tunnel_crypto`

namespace unum::ucall::test::tunnel {

/** Marks @p bytes as secret for Memcheck, which reports every branch and address they reach. */
static void tag_secret(span<byte_t const> bytes) noexcept {
    [[maybe_unused]] auto const tagged = VALGRIND_MAKE_MEM_UNDEFINED(bytes.data(), bytes.size());
}

/** Publishes @p bytes, as sending them on the wire does. */
static void declassify(span<byte_t const> bytes) noexcept {
    [[maybe_unused]] auto const published = VALGRIND_MAKE_MEM_DEFINED(bytes.data(), bytes.size());
}

/** Runs every pattern row over the kits @p crypto_type_ names, with all secrets tagged. */
template <typename crypto_type_>
static void check_kits() {
    using crypto_t = crypto_type_;

    byte_t initiator_static[secure_tunnel_key_size_k], responder_static[secure_tunnel_key_size_k];
    byte_t pre_shared_key[secure_tunnel_key_size_k];
    byte_t initiator_script[secure_tunnel_key_size_k + mlkem768_seed_size_k];
    byte_t responder_script[secure_tunnel_key_size_k + mlkem768_shared_size_k];
    expect_true(system_entropy_kit_t::fill(initiator_static) == secure_tunnel_fault_t::none_k);
    expect_true(system_entropy_kit_t::fill(responder_static) == secure_tunnel_fault_t::none_k);
    expect_true(system_entropy_kit_t::fill(pre_shared_key) == secure_tunnel_fault_t::none_k);

    for (secure_tunnel_mode_t const mode : tunnel_modes_k)
        for (secure_tunnel_exchange_t const exchange :
             {secure_tunnel_exchange_t::x25519_mlkem768_k, secure_tunnel_exchange_t::x25519_k})
            for (span<byte_t const> const keyed : {span<byte_t const> {}, span<byte_t const> {pre_shared_key}}) {
                expect_true(system_entropy_kit_t::fill(initiator_script) == secure_tunnel_fault_t::none_k);
                expect_true(system_entropy_kit_t::fill(responder_script) == secure_tunnel_fault_t::none_k);
                for (span<byte_t const> const secret :
                     {span<byte_t const> {initiator_static}, span<byte_t const> {responder_static},
                      span<byte_t const> {pre_shared_key}, span<byte_t const> {initiator_script},
                      span<byte_t const> {responder_script}})
                    tag_secret(secret);

                secure_tunnel_config_t config;
                config.mode = mode;
                config.exchange = exchange;
                config.pre_shared_key = keyed;
                scripted_handshake<crypto_t> handshake;
                handshake.initiator_entropy.script = initiator_script;
                handshake.responder_entropy.script = responder_script;
                auto const* const pattern = crypto_t::pattern_for(config);
                handshake.start(pattern, initiator_static, responder_static, keyed, {});

                byte_t wire[secure_tunnel_max_record_k];
                for (std::size_t message = 0; message != pattern->message_count; ++message) {
                    span<byte_t const> body;
                    if (!expect_true(handshake.write(message, {}, wire, body) == secure_tunnel_fault_t::none_k,
                                     "{} message {} failed to write", pattern->name, message))
                        break;
                    declassify(body);
                    if (!expect_true(handshake.read(message, body) == secure_tunnel_fault_t::none_k,
                                     "{} message {} failed to read", pattern->name, message))
                        break;
                    // Keys that arrived sealed are public too, though declassifying the wire
                    // covered only their sealed form.
                    declassify(handshake.peer_kem_public);
                    declassify(handshake.initiator.remote_static);
                    declassify(handshake.responder.remote_static);
                }
                expect_true(handshake.responder.handshake_complete(), "{} did not complete", pattern->name);
            }
}

/** The newest kit of each family this binary compiled, which the library's own top class picks. */
inline constexpr sz_capability_t compiled_capabilities_k = sz_capabilities_compiled_cpu_mask();
using newest_crypto_t =
    secure_tunnel_crypto<sha256_kit<compiled_capabilities_k>, aes256_gcm_kit<compiled_capabilities_k>,
                         x25519_kit<compiled_capabilities_k>, mlkem768_kit<compiled_capabilities_k>,
                         scripted_entropy_kit_t>;

/** Whether this CPU runs every kit @p crypto_type_ names. */
template <typename crypto_type_>
[[nodiscard]] static bool runnable_here() noexcept {
    sz_capability_t detected = sz_cap_serial_k;
    if (sz_capabilities_detected_cpu(&detected) != sz_success_k) detected = sz_cap_serial_k;
    return (detected & crypto_type_::sha256_kit_t::capability_k) != 0 &&
           (detected & crypto_type_::aes256_gcm_kit_t::capability_k) != 0 &&
           (detected & crypto_type_::x25519_kit_t::capability_k) != 0 &&
           (detected & crypto_type_::mlkem768_kit_t::capability_k) != 0;
}

} // namespace unum::ucall::test::tunnel

int main(int argc, char** argv) {
    using namespace unum::ucall::test;
    start_test_run(argc, argv);
    run_test_case("run_constant_time_serial_cases", tunnel::check_kits<tunnel::scripted_crypto_t>);
    // Valgrind hides HWCAP_CPUID, so detection reads serial there, though it still runs what the
    // build host compiled.
    if (RUNNING_ON_VALGRIND || tunnel::runnable_here<tunnel::newest_crypto_t>())
        run_test_case("run_constant_time_newest_cases", tunnel::check_kits<tunnel::newest_crypto_t>);
    return finish_test_run();
}
