/**
 *  @file test/tunnel/crypto.cpp
 *  @author Ash Vardanian
 *  @date August 4, 2026
 *  @brief HMAC, HKDF and entropy vectors, the X25519 kits against RFC 7748 §5.2 and Project
 *      Wycheproof vectors, and the ML-KEM-768 kits against NIST ACVP vectors.
 *
 *  Vectors come verbatim from RFC 7748 and from Google's Project Wycheproof (`x25519_test.json`,
 *  `XdhComp` group, curve25519); the low-order-point cases are that suite's, not hand-derived.
 *  ML-KEM-768 cases come from the FIPS 203 keyGen and encapDecap sets of NIST's ACVP-Server, in
 *  <tt>gen-val/json-files</tt>, keeping their @c tcId in each label.
 *
 *  Checked against every kit compiled in and this machine runs, because a CPU class only ever
 *  exercises one, and against the radix-51 field on targets no kit picks it for.
 */
#undef NDEBUG // ! A test's oracle must stay live in every build

#include <cstdint> // `std::uint8_t`
#include <cstring> // `std::memcpy`

#include "crypto_x25519_radix51.hpp" // `field_radix51`, `serial_words`, `scalar_multiply_through`
#include "secure_tunnel.hpp"         // `crypto_t`, `hmac_of`, `run_of`, `from_hex`

#include "ucall/http/messages.hpp" // `serial_hash_kit_t`, `neonaes_hash_kit_t` and the other hash kits
#include "ucall/tunnel/crypto.hpp" // `serial_x25519_kit_t`, `serial_mlkem768_kit_t` and the other kits

namespace unum::ucall::test::tunnel {

#pragma region Fixtures

/** What a scalar multiplication yields, which a bare @c bool cannot name. */
enum class shared_secret_t : std::uint8_t {

    /** A usable secret: the peer's point had large order. */
    usable_k,

    /** All zeros, which RFC 7748 §6.1 requires be treated as a failed exchange. */
    all_zero_k,
};

/** Generated from RFC 7748 section 5.2 and Project Wycheproof's x25519_test.json - do not
 *  hand-edit the hex literals below, regenerate from those sources instead. */
struct x25519_vector_t {
    char const* label;
    char const* scalar_hex;
    char const* point_hex;
    char const* shared_hex;
    shared_secret_t expected;
};

static x25519_vector_t const x25519_vectors_k[] = {
    {"rfc7748_vector1", "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
     "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
     "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552", shared_secret_t::usable_k},
    {"rfc7748_vector2", "4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
     "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
     "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957", shared_secret_t::usable_k},
    {"wycheproof_100", "a046e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449a44",
     "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
     "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552", shared_secret_t::usable_k}, // RFC 7748
    {"wycheproof_101", "4866e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba4d",
     "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a413",
     "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957", shared_secret_t::usable_k}, // RFC 7748
    {"wycheproof_102", "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
     "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
     "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
     shared_secret_t::usable_k}, // RFC 8037, Section A.6
    {"wycheproof_32", "88227494038f2bb811d47805bcdf04a2ac585ada7f2f23389bfd4658f9ddd45e",
     "0000000000000000000000000000000000000000000000000000000000000000",
     "0000000000000000000000000000000000000000000000000000000000000000", shared_secret_t::all_zero_k}, // public key = 0
    {"wycheproof_33", "48232e8972b61c7e61930eb9450b5070eae1c670475685541f0476217e48184f",
     "0100000000000000000000000000000000000000000000000000000000000000",
     "0000000000000000000000000000000000000000000000000000000000000000", shared_secret_t::all_zero_k}, // public key = 1
    {"wycheproof_63", "e0f978dfcd3a8f1a5093418de54136a584c20b7b349afdf6c0520886f95b1272",
     "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
     "0000000000000000000000000000000000000000000000000000000000000000",
     shared_secret_t::all_zero_k}, // public key with low order
    {"wycheproof_64", "387355d995616090503aafad49da01fb3dc3eda962704eaee6b86f9e20c92579",
     "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
     "0000000000000000000000000000000000000000000000000000000000000000",
     shared_secret_t::all_zero_k}, // public key with low order
    {"wycheproof_65", "c8fe0df92ae68a03023fc0c9adb9557d31be7feed0d3ab36c558143daf4dbb40",
     "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
     "0000000000000000000000000000000000000000000000000000000000000000",
     shared_secret_t::all_zero_k}, // public key with low order
    {"wycheproof_66", "c8d74acde5934e64b9895d5ff7afbffd7f704f7dfccff7ac28fa62a1e6410347",
     "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880",
     "0000000000000000000000000000000000000000000000000000000000000000",
     shared_secret_t::all_zero_k}, // public key with low order
    {"wycheproof_1", "c8a9d5a91091ad851c668b0736c1c9a02936c0d3ad62670858088047ba057475",
     "504a36999f489cd2fdbc08baff3d88fa00569ba986cba22548ffde80f9806829",
     "436a2c040cf45fea9b29a0cb81b1f41458f863d0d61b453d0a982720d6d61320", shared_secret_t::usable_k}, // normal case
};

/** A vector's two input literals, decoded into bytes ready to hand to the library. */
struct decoded_vector_t {
    byte_t scalar[x25519_key_size_k] {};
    byte_t point[x25519_key_size_k] {};

    /** Decodes @p vector, checking each literal is hex of the right length. */
    decoded_vector_t(x25519_vector_t const& vector) {
        expect_true(from_hex(vector.scalar_hex, {scalar, scalar + x25519_key_size_k}), "{} has a bad scalar literal",
                    vector.label);
        expect_true(from_hex(vector.point_hex, {point, point + x25519_key_size_k}), "{} has a bad point literal",
                    vector.label);
    }
};

/** One field-arithmetic backend, so a check is written once and run against each. */
struct x25519_backend_t {
    char const* name;

    /** Which capability must be runnable here. */
    sz_capability_t capability;

    /** Empty for a kit this build left out. Called with spans, as GCC 16 decays an array argument
     *  of an indirect call to a pointer. */
    bool (*multiply)(span<byte_t, x25519_key_size_k>, span<byte_t const, x25519_key_size_k>,
                     span<byte_t const, x25519_key_size_k>) noexcept;
};

template <typename kit_type_>
constexpr x25519_backend_t row_of(char const* name) noexcept {
    if constexpr (kit_type_::compiled_k) return {name, kit_type_::capability_k, kit_type_::multiply};
    else return {name, kit_type_::capability_k, nullptr};
}

[[nodiscard]] static bool multiply_radix51(span<byte_t, x25519_key_size_k> out,
                                           span<byte_t const, x25519_key_size_k> scalar,
                                           span<byte_t const, x25519_key_size_k> point) noexcept {
    return scalar_multiply_through<field_radix51<serial_words<void>>>(out, scalar, point);
}

/*  The baseline leads as the reference every candidate is compared with. */
static x25519_backend_t const x25519_backends_k[] = {
    row_of<serial_x25519_kit_t>("serial"),
    row_of<haswell_x25519_kit_t>("haswell"),
    row_of<neon_x25519_kit_t>("neon"),
    {"radix51", sz_cap_serial_k, &multiply_radix51}, // Instantiates `field_radix51` on every target.
};

/** The backend every other one is checked against: the one always built and always runnable. */
static x25519_backend_t const& x25519_reference_k = x25519_backends_k[0];

/** Whether this build includes @p backend and this machine can execute it. */
[[nodiscard]] static bool runnable_here(x25519_backend_t const& backend) noexcept {
    sz_capability_t detected = sz_cap_serial_k;
    if (sz_capabilities_detected_cpu(&detected) != sz_success_k) detected = sz_cap_serial_k;
    return backend.multiply && (detected & backend.capability) != 0;
}

/** Reads the library's yes/no answer as the named state it stands for. */
[[nodiscard]] static shared_secret_t reported(bool usable) noexcept {
    return usable ? shared_secret_t::usable_k : shared_secret_t::all_zero_k;
}

/** Lets `{}` name a secret's state rather than print its ordinal. Found by ADL at file scope. */
[[nodiscard]] inline auto format_as(shared_secret_t secret) noexcept {
    return secret == shared_secret_t::usable_k ? "usable" : "all_zero";
}

/** NIST ACVP ML-KEM-keyGen-FIPS203 cases of ML-KEM-768, keyed by their @c tcId. Each pins SHA-256
 *  digests of the expected keys, since the keys run to 3.5 KB. */
struct mlkem768_generate_vector_t {
    char const* label;
    char const* seed_hex;
    char const* public_digest_hex;
    char const* private_digest_hex;
};

static mlkem768_generate_vector_t const mlkem768_generate_vectors_k[] = {
    {"acvp_26",
     "e582b7d75e6c80b05ae392a1fc9f7153b12390fd99930368cc67a768baebc8a0" //
     "1cdacb8740c0b87c4a379575f187b367cbfa3b300bf591b109f79816e9cbe8f0",
     "4158f6afb5e516c99f1da07da8c651348422b17c1f4e9a08ad73fb1f91249b3e",
     "7aab35839207f72b310abe36e2daa1cc7ff6f7fa8941e439967cd47d9b437079"},
    {"acvp_27",
     "3e5848db624613f7ac144457cc1375f006fa8cb953e767dc9e7428d00f5dad8b" //
     "012dd6c2f0918b9eb6182474eb86d848f65974759d59ce151a396deee4ca10d1",
     "26eb7b8190b6038f6acca606bf563fd15425f3659b5170f10cd4cfadfcad084d",
     "87908625991831229045ef4931ddc20c007993d02ce5abe643fc101bfa702c88"},
    {"acvp_28",
     "882fdea55c6b497a6f2a1321fc82160c630d9a1f2e35bbe0d3332e3a0cfbc8c9" //
     "3a21f601923c559179a3aa5839a148487379eaad934bf27f3071e1b1fdc21d1a",
     "45a9ea5951a229521be49f542520fe6fd8160684b2fcda2edf5d3d49a5991231",
     "5d31de843950557c633c01c7b2d2c3a5e95d051a30a23457dfbbd96d6b94cd74"},
    {"acvp_29",
     "aee013310d04215b77f073a7e22b77bf0221394a08e96bd07e3c99a9af45f16b" //
     "7dcb9d6a2c3832e5fe9261e29172375a78cbecda0ef5484c4b3f6940ea20edd9",
     "d1114b2c753f5a1ad7542bc63b9386718bc1ac3f9eda7257fc9ab70c5c76262e",
     "517b5165953eff70f2340e3c1e318bea0d296b731ed629eaf07ff84baaab6cee"},
    {"acvp_30",
     "b5dcc09f5402f5da7695e1d61b4c1ce11380347d4c6bef40ba11e94e755b1afc" //
     "ab6eae982dda0008cf1bdc59b5c8ac88ba11f169798aa56374ed7a550bc4f552",
     "95a35d0fb2fd9c12e71b14c5e6980bbf8076e5fac0981de0a0b0f401bc294838",
     "a8b65a412db4d41da792ef4e90018121da504665270d6e2ec3dcf63a94b7088d"},
};

/** An ACVP encapsulation case: the decapsulation key, which carries the encapsulation key, the
 *  coins @c m, a digest of the expected ciphertext, and the shared secret. */
struct mlkem768_encapsulate_vector_t {
    char const* label;
    char const* private_hex;
    char const* coins_hex;
    char const* ciphertext_digest_hex;
    char const* shared_hex;
};

static mlkem768_encapsulate_vector_t const mlkem768_encapsulate_vector_k = {
    "acvp_26",
    "54027a27bc42346bce5e19b84b074781179cbda19557105f95a0639c61357dc8" //
    "9a0bba38a8b9201726219434905dd2bbd5f7a57fd2135ce12c094b5829f97e40" //
    "fa7ae08b579322cd2e87a4b060c095c1283af19ab5761fcd5a5b556388f8582a" //
    "8d941f6974857afb4efa624715772b04fa5a860999fbec9a3e3502ebd7879cd4" //
    "8b2b2885a9927845ab292395944c1b874dea356bec5c34bc10d7aa9ece2630d3" //
    "276c0f248d70549456c70b7cf6078830b7116197264179b1825a2e8bbcf6119b" //
    "81a7b9f1a3b1ce91aa2112be43fbba23dc780d34085f3730be10a824b7b0cbb6" //
    "b3e54a6ce42281b72680df4b40631a173f60b92c306392e09821b771e7ab2111" //
    "83678b58a81340c8e1e13b49d86422d506b2024bfa974201506d9a2a099ca679" //
    "c4f36ce2d6a0ee56a04f9115b9503f27a328ac49c846a4397268909439bfac89" //
    "66520758cd43109944a2eb9507767406d6f08cc569792ffba976b08132c3236b" //
    "f4be514baf92470b3ec70cf3077b90875831877e852b45bd1a8ddc2b9368a721" //
    "d83c6cea305d2ef50031051bb3a395934ab950485ec8315c3375940be62ee333" //
    "647f16718734b1ec81c4cc1902761689e72acf695b8834b04b90583adbe13bbc" //
    "731c8c33cb695154f540825e84b27c8739d2962c8230ae3e09286ddc069de529" //
    "37e18d0840ad339caa6d55418bfb400e83bff410a56b76c8d8d35b7b7ab2ced2" //
    "3912f7c4cda590980a2306ca9cbe87a4c7f5babce351c064a984236e2de2511c" //
    "74aea2226648a80d830822b00b417501574e1c1412c32a323894ddbc629c4c30" //
    "b1d7645893b4c1643b5f12729f2a389cf38f2045807049028271592900a79066" //
    "b92159a75d5c08683c4696ca5e0ae10036b5c9df34cf61688ebc024f0ce78e26" //
    "f3a329ac36bb22050ae7439a86bda6673bd4250f354653ac77990ffb215ba1c8" //
    "cbe0a4f4cb3818c926215519a6e257e407a5a02470141cba499999ad053cfd89" //
    "b106c855e7daa8734218ed061ba9ba82119805940a4a67e4c1e162a9c58a9369" //
    "8bc82f620d5bd761d2f5795a512d74753bf4881d34d476a826923d534928b77c" //
    "52b3b7b28b48d6867799165412815eb7b5a79d184c12918908b410d7405e7bac" //
    "a50f0067825262004a9f739c7d569a6915c30c4a624c4cf7c9a559c13ec54075" //
    "9baea5a32715f1815e79bc23836eb96726bbc787ad1a25aa2a4783c78bce9aa0" //
    "5e9234c9e938c73a6e89cb1f00878b687b1bdb453e7c60203f8c91755ca7b3ea" //
    "763601708ac6a4ee8b05a42b7f8941006803ab66288718807214166519eb8a57" //
    "c897efd80dd346a103aa4e8fa4285cf5b2d87448f110647e7a20de210010751a" //
    "fe70b4da1c662210548dd8c0ea5aafd26b0363a85bf675bc0d8a77e6187ae5c0" //
    "41d8779dd770a4a7917317a48222573c940419269193dfeb7b41022cfa6009d3" //
    "b48dee229f0d220a9960707d95292a9aba8a1bab48647be125ac1fe33a559188" //
    "70b59c2a1005f8b2acaa659aa312033b6c9518f38d03581112a307907779b0f1" //
    "99c7471a8e7a7226ac6f87a420291b8d841bb79d5974642c29ce11aa36149d32" //
    "1780aa32910aa00333e738504c14b725921c8c8fd956805b7597f7e632d1a861" //
    "9c6839354086919bc7b8a547ff18b523075fd1706856400952489e4cd13ed8b1" //
    "7a817a3076e0947b860ec9558bd9d3c94df5418a7a7301763999c09996715ce3" //
    "2aacfef767a44969925949cc9b8120cb78953bcf6fb8282427cb3f4cbbc50ab2" //
    "3274493a8ba7e5c09088160fda731b55980867912bac53125b27073bb502afac" //
    "5e74973e0f3601dc50ce08cc7f3fa44ce331a43f9673be745295e693077264a8" //
    "e238f0a912c0a59c44d561e2a8bd831541fe869b3110b051100db3517f87510e" //
    "cad8651ce4998bb648002ba41a5351fa2a4ed94a58cb707214a59f8876176cf8" //
    "2fceb99364971c7c0896e8b62c0544463ff101983c2045981ccd9173eb33ba18" //
    "483ed915bd11ea950db3a8787c105263242e3a64c748b8b1a5947880c5bf3896" //
    "e08b4b9916a39fd70c2ff8bd041a2b18e251d16a276e38100a613ea96a86cb36" //
    "52dcc83f2d31cd9f8b79e42541a66752d191436cf5b5d8350ee7835cdb122855" //
    "392c1da5c33fda12ad1028f2806861a2ab9c63785fd11e220346322c250936ab" //
    "819254734a8dc9241971ac90cda6696adb90d1e327dc977841aba38324c8fb20" //
    "92784942003a0808e5546d034592f03bacc19e3138c9070ccea80a933d536c49" //
    "e4771091af8a70207d474574c64b9f1c8e47224174061117e98c18897a7b1b3c" //
    "4478c6558c321a89a84b6c508947cb61c89204fbca43bcaa1d688f768b02e50b" //
    "abebf0c5fb8962b2355973c4193fa92e0ce4b9f8473e154828c986bf63e1cd98" //
    "5c6f0462c9b4374594d226c5e99b8a844978db8dd2839e27138aacf75e917635" //
    "cec4b407a54f184c22f62981b9f4552fb334ff2b7ff68b470fd61b993c32581c" //
    "c0f39881a5a6a769a60297f4b0579acbf52a8abb143885886245ca2636e20498" //
    "959e4f2857ab96706e6409c4164ba88c7193e568e4446120215a6d8499c6b4bc" //
    "559628a9f481c7db51e2e10df1f4339a647b4ccc0405b79f70a90ca9a8ad0778" //
    "9222ba6e66c3aff42b61baa637af15126c88b2e210a7cad9cb08cbb5123a7f9b" //
    "b4ad63daaea6b43f9aaba561212823cb898a676c967b2d64f4b6333439f8993b" //
    "d7b19687248926e077a9700431a59157b9668ee022b6d31343f15c08f1448887" //
    "7dfb30a552c06f96a16f354b9a3f19090b32a043b43256ba5b1088b56a412558" //
    "8c8746d4099ea21c4f33ad8c5c7c32286dee2ca76fc2651d57aee9d847824ac6" //
    "09b5bfd5c87316c2afe0e153d6326af89987ecb70cf0a0a77fa000e0e0acc268" //
    "5e2317429c3a7513f42873cb98f669703ae9146919226db58d6c2b93b6f50c7c" //
    "dab677b505945a0f2523886c1b82a6a7cc7eba9251096d88360d7ef6473acbcd" //
    "359a0d20414b95c209b2413b1483a3a061386377b28e3896bcd8c5e2692681cc" //
    "803e1694efb6ce353082ffca4079ea9bb7b2025bcb68990466ed2803ab11516d" //
    "80325dc4cde3da9e020653e084c45f837c88711df3aa6075741c1283121c8b1c" //
    "691013969a62b2563e556206cf0810848691c7c408d018617a7300ad943e189a" //
    "9b44512ef13b669831392f1329e2ac7c623aa044223079139b7f1c213e93682e" //
    "d86165468377d40884310163a5539f27745e667adf506896ba933b002e4d50b2" //
    "497ecff09d0bbca4f7e6f9db9e10c643d23701bd6385e163cf71c1e919a6e20a" //
    "03ecc855c2acd21b09157de2efb9a09fb3550dfee752404bdec48383110bb08f" //
    "4faa97428d2ea7c8c4465ab3bb7600a9220b115e89ef378ee3c83c4aa9991c3a",
    "4e77596168711e913965d8175ac3bd76aab08b7f9385a02ae883cf6c6e17dd81",
    "6aa5618fa7e32446603b9b828f0367fde929305f422d29fbbd5e36e98c94f07c",
    "79d74f6c6c2d916bec47bd828fd9b67295a37f54927fab1263c0d122f1c6f1ed",
};

/** An ACVP decapsulation case with a modified ciphertext, which must yield the implicit-rejection
 *  secret rather than a refusal. */
struct mlkem768_decapsulate_vector_t {
    char const* label;
    char const* private_hex;
    char const* ciphertext_hex;
    char const* shared_hex;
};

static mlkem768_decapsulate_vector_t const mlkem768_rejection_vector_k = {
    "acvp_88",
    "5de17b5a596d15390d5695541cb03fae4073e601c7557894ab341fc31982bba0" //
    "c92e04badd2a826fdc166e72af2838703fe94f87bab64cd971879b6bb8c84a52" //
    "c318834c46ae1028cb839fd912773714c651dbadd69a7323e1193059bd4799b1" //
    "4f5cc2ca92219780b3befab65c91b637023b4baa4a63a37d83240393442bb938" //
    "6b625a977a5388abb435fb3453e34633a0b803ec28be691c258fe610364b8955" //
    "7c7809357a4c691925ac7d4bd2621f76a07a4b26b3b45a109957d6e236e83592" //
    "71f8b4fc054af05158ed6026140543f2d905cc144c3436c966e92e89aa24885c" //
    "044eca3610921cb1a508e71b2a3f979e0a33c1edb61c2303057842c937453904" //
    "c80f4542bf5db886636c8bc392cba8b74afd210b3d3400b7257ea2c2ab03d577" //
    "c95170d5c7771c54b63f9c6030cb6f02f9516502c478002af1bac2e11b58ec20" //
    "09fb085aa8b48c51d4b13375679e7742cb97548b1b8861216e3b739146487405" //
    "466ccbe1a3ebeb9c6553013cc86ea0fb2cdfe8bb93e38e66b762af97a98ad17b" //
    "6f6b1afa935a50bc3e7154229904578fb90d07030ea8716a1af9c787f789d4b2" //
    "174673131021092a84145d183421ecca36142f4316614c2001bb33ce044c257e" //
    "b592b3c57fa7cb7a3e1ac24da08c15a5a0af31900fb2147bd83da4d58b6aa5a1" //
    "09608d53b0a86aa13147435a6fdbad926bb65b83b0df6c432af258f2ac57abb6" //
    "3dd5e6c272c50e5d6ac34fba51573245d3a06a1d593fae29240883883a5c5b25" //
    "058b99f49ca6894e9ac225bf44213537204e824c46f9704b89c3c16a52bb1337" //
    "81583317968010c86758c5bf7c190c34b8b7331b8242c84cc96278ae586f8472" //
    "225e795663b379a93c4696407c00504c810c5fc499a98ba67c0ad6718ba32d40" //
    "49713b65147ab1192fb46a2ea7023423aeb6526a80585f551610abd45726864e" //
    "0af9482f498822778471cb895d1cb1aaa144409873b1eccaecf65a5f5298cab6" //
    "85caa0a193584943dcbaa84c255df35ce752630a110a988536c8e02ff0554b57" //
    "25221ef98614e1bdab923bf222567882869bc819ad470145589d3d749372333b" //
    "a5977e2664c56c729e7005b4500544184652d2e1653f813c4829c8787a6e63aa" //
    "b5ee171c18ba4b0c5b3994da4af6c5399c71c910811bdbf48d0267737cf6a791" //
    "7b80d6c76aea1c091c943d1dfb1b6f280414d93898e759717509770b215aeb81" //
    "9dd4b1c425cde0259791129f090ab15d81488adc92bd8707edf3c1ebe228cc01" //
    "c8d2dbc7c7024b96b2125b965af626aaabfcb7ec2c1a33487c8bd3745fe49c78" //
    "69172e1b6a8d92632d712b56886732e480d4100a36d8b8b56107a26c8cf6f5a0" //
    "7d51b9ba54a52c9a40ad4c31eb687acd445d580107b6948119e555c0c357a8e0" //
    "bbb8c62404c46d3b232c8f0a40af3b7a05b8bb71f04ed5eabec380b75bbb4d26" //
    "2ba1da07c11a958f04cb6483b4737462c2a9a346761c22888a99233511c31a0f" //
    "b1cb7c97d6a3fbe78addb6c8df1575d7293e98d3cba1dab3d393a55f3c73a38b" //
    "8ccd6bcc42b31274cbb7c46acc8c56a85e58bd5f49b736423bf9a050f4e5cb6d" //
    "395f499624046011c3b02e7b98a02e9b6fb561298da8883ec2b2de4a2db0aa93" //
    "8c6a9c67a137342bba5a1a7191c17411a649e9b9b47f0c3522264c38f6643743" //
    "8c7b75588787bb03b1c073d668b355239e7502840a7183e9c9e49270a1339941" //
    "e17733792d4beabe4dc50a2351a3f1aa11323490511bb00371ad9ae72f4589bd" //
    "5da732ea52892d8a6f98386e67d3b8cc97af61ca9c15c23a97725ba5c8204527" //
    "86cccc34751ccf13f72d2af1a0b7f81f698b5b8ff9a2cd5b076d23a6219ca945" //
    "7338236c743360cf9e8a19dc83cea7f5be17d084835b8ed700cb0a1c9d7cdcc4" //
    "f5526b63c34d623749c9992a19957aa5c0894a623821acc3cca0b9410c0f8cd5" //
    "9757c53899c1a0d327733c0b7f1961b0c74b9ddbac662c166c5f787141f81d19" //
    "b907e8a042fd2b01794b8968486e69fa02fd136ded53c6a633899a368442acca" //
    "49f66eb4766a16247128c38b7e0287d3bbb1594324d6b1c9c80a368c5903a008" //
    "0ebdf6c72a27aa10286859382349d39f9c91acb06800152b9edc9cb965a5ac9e" //
    "7c8a6f1439b18b2fe1942c9b9943ee830a7adb5eec6501f593361e0c95625b74" //
    "97a02a30173faf47c74dcc4e99a436864a5110130b2b6c8007015d1ebb15c232" //
    "bf91ab19dca7711ed97d98637e051a1e686b21f9eaac8652129b69102eb4a4ca" //
    "0906ec9489daea054dbb7afbcca5c4c8c511b753e8847224f95a3fc8b12a6561" //
    "4c8c04ef58a56ebc1170a48886f04e24976411e88e44220f1ce13bba414775e4" //
    "63e9826572b6a879625b348aabc7a6445e95052c77b13db39f1c719ff597b688" //
    "a73a23d7912c3ac06b6b8324153e3b2b4c63b361be77267573c5f2a88477a259" //
    "71778151a96b1c8c3033d0a43c7378736a2caf73143e3cc348fa239f74a3ddd5" //
    "1cf10acfd78735f1136576c97718d7822635b2bdb159ca2701493489f4fc8ba2" //
    "7a5c891abf9d73316c7583248956bffcbb790c3519b010018887fc891d98b33a" //
    "a62582f0d9cd790626afe183269834c742589497155c5545706c0e397b25909b" //
    "18ec3c734b824a6095c2b0843a0a165a88729dfc1bc0319797946ba4e3d85e3d" //
    "20b1e0cb1eab0547ea30c41056835d3c78a7487f6cb774b9d68f7e613f566871" //
    "7bf81498617fcbc730f93377656c9a6033347a4ac0749374ba8807e244075878" //
    "8cf7056f9480936524608704281499a7b04a46fb595c7bd274568b2c70074420" //
    "59bff1851795739568334b2dd3517092632d839961f7a2b23b33cc3831217ab6" //
    "ded0a413118f369b859507ad1eea019d0c82b1341146b58da521535e55904ac7" //
    "145bdc7174c82e5bc877dafa993049ceb9d3ac2a81955c5508cedc1331a28bce" //
    "2827d127a0109a8512fb78bbac2cfeb31a997a091af60414e637597a38246842" //
    "13588386055e64a515da5a5c670a81ac972b2f6cc6e82abff1150bf5901fb0f0" //
    "186f4ab76ee22a3638a0018c8dfa04777357cdc5c667f0f81e1b6a833e67529c" //
    "71854bb32d206b39ab3247db61ac2874344d82a8b818178c8589e5419d558414" //
    "f3fc53b72823357b0b50138d4c80864db3685944732793467f5989f283589178" //
    "994aa63b01a68d2ac8cad2f3b3b62c6f5aa7ad4bc2cabaf306dc37cf46428855" //
    "f23e6988bd2b21349bc1223a819b54473f397c60f6d4777dd1775e3685ead34b" //
    "9a162c0625e876dd243debe6b4d6e1a2829abdf70d120c02c34ce876bec17a72" //
    "4317826d17b0b62b5fd188ab789f3e51172428146a05978d22a98642c3ae4003" //
    "571a76168392f72fdfb415510f1125c8bf5f5474a27277b71147c9eba71cab9a",
    "c4ff0334ee9e01b04014ca57fd3c1f02f6b4fa91490864fe7be3f3601a0ba877" //
    "91c73ac5a54097fbf4c21a8c5051a5ea8a32150ac7f4dda59280afcf938b6b5e" //
    "7a023235c2aa330cdc0a976c5387bf1e92ae9c9d195436904cc9a4f9d7f2fc90" //
    "317957b9744a6f4278bc48094bfe26c9aa09cafe0d7d8e1fc04416ad27c37e95" //
    "0dbcfb696a6f9bb96325f99d7143770e9f45c1e011bf6b9e550f28e8dc151d56" //
    "1a0b3048b1fcc07b2ebe0790a589a16c7bc75fff4cdc90dfb571bcd0dce00dca" //
    "e5495b54f66881548a0fdbd1b90e529ad7fa2921874088c96af8fb99c7f62156" //
    "0ecc6691c69a8d02322d671f67d67c663bba9b0ba451798eefb2c148324961c1" //
    "45737325731fd6b8383137400409478737e792f072a0ed2e7f43768cd132eccd" //
    "bbb393ac435934d1fb8adc17551d3c2a1d9db4c205888f58b630c80f2c98eda0" //
    "0b7e6f2e3e0c6d4124866964c98bd086daa126215a98293957c6ad68724b2bd0" //
    "e4cf55a45fec8c03622b3b358d3fb45b619d3286e5d7bc429d9e06342b384857" //
    "67bca1898691208b4786a3258be2e9a6bb5ab2ec7b8cf3752bdc0e4e6767f5e4" //
    "6d7221bc8e8bd69f36f1b14c6f4b15272b780c18fa118aac52a390a28e886277" //
    "3789113371cdcefdc4b45547be5f26a9bc3151fcb87fd9c50a99cf4338562023" //
    "a15b13860aff9daac05a2409834c0b68ee3a635261053546407e8cfa75046f55" //
    "978ad9b2afecc8a79d35b8349e0a33f90f23ad6648761f400228d83fa22366f0" //
    "d2613814b505c29069fa8f3cb0b6143de9baf4e9dfdaf2b606cc577d06d2b327" //
    "94c41199f06517a475313fc9f9d433099fc7b310c99fbaa132082b05c332b00c" //
    "b3871d2dcc60fa33f8956074b87a2c1e4ea6609670f0e81dfd75ad8b68ddc912" //
    "17127930659c6a29e07a9e5102908e218f101d5feec11f9c3e759e381e74379f" //
    "648c29f7033bb58afca6590f0f84fee54510a78ed12528c960a93a691ff1667e" //
    "319d641f97c16cf1d45399daa03bd5ea15c806f19d4e759d641fe1071449cf4e" //
    "13c70d1c58d2265d53eb07a5cbe012cf9fd6768221d27e69d727af657e215159" //
    "3207909d1ca11a8c96e2ccca095c3bb811c87ebe14e995ffb7f763b47ed0eeb6" //
    "04a0cccd74ab0c29dfcfe3b4620f5e8eb3ffd74ae9bc7a6b48ae4651d430871d" //
    "4651e64c2b2fbe5701e2c64e20f5279157b55e3e9d166caf03fbaef2472e960d" //
    "1a0160a92f42d1834b5d493e52e9d0897dbfaa373208eadc16fcff3ce8ae4022" //
    "6a469abc60b9a1b67244c5aeebf1abaecfe9dd9f9c1183f125d3b6172afb2c6c" //
    "c29125a9f8c3a8b31fa880fc447719c5e58c50c4199e17ef9a061eab483bbfe3" //
    "70f277b9ca09b3e3e6ff39e97ae392c0ef0b623f9be056db4d21e7704b5127d4" //
    "2f7fea27fea8f9186044e49d2c2d51758329c8cab35b00df58c91a5e2f6fc6fa" //
    "afcd2037ba982052f02f204508c9b2c7d6ef53955372010fb3505c8c8e27677e" //
    "f37ef07bd619342aa3fa6de31eb7e6089ef5f0bf9c4aeb024f9161897906c643",
    "2cfb695710a6c4377f46c20c13480aef7ac56030d47a0ab5af07ddd6062c28f4",
};

/** ACVP encapsulationKeyCheck tcId 137, an encapsulation key with a coefficient at or above the
 *  modulus, which FIPS 203's modulus check refuses. */
static char const mlkem768_out_of_range_public_hex_k[] =
    "026dbca9319a20dcbd8aa0ae721344710493091c20de43273a821043b0ca062a" //
    "37af3a4dbe33b503d01375ba11f06a4f10c7a961746f68456b013449f3e416d0" //
    "e63a40740a1123c5c1051ffdc8ac8bf9c5ea1246ca16a9f7fc1c8e750cd0c40f" //
    "18584a473a0719591f1040c2d7db72add962ac278a96b4836c1b6f2c33b6acc3" //
    "0e4865487b1cb2ea609cef60cd7715715ecc1d0a541a7286962c26adbad87f21" //
    "6c5c6073c579153371a767172784f5eabae70773102b0728d422b1a8b51e09ac" //
    "56f8a11f4b40f70b9d7e7380130c977563c6f50ba07641c3633363d102a11d39" //
    "56cb363ecdfac9e82467715319de73bd82931803b09b9e52315f3b9e90d634e7" //
    "b43a097b020f20613fe42ad941a88e7461d831cce093cdb88331e8283cc0e18b" //
    "e0c40f89523ebf09ad35c5c4c44708d4e028e6269bbd7721c8f5c2dfc5570f6c" //
    "b9721b6d9bc303d7c525646539a809200bf3cc30f902eac04471fb79744cb82b" //
    "eacc31d97eec934caa13bd607717c811241e4379762464713630d4fcadc9e890" //
    "a6a96450a786b5849108602951960ac9da84f10a97b04b66e7304cf234804eda" //
    "ab8c9355bf05af2c6346a694c87a90013779904e183d8cf7bda6950b58fa4a78" //
    "195bcc7659bb040e6a642741b90e4e27292340a7224b2cd6d53f21311a497516" //
    "030606eb206ee9625fb0db621ba10efc604f2f696d11e667efb24319193e16c4" //
    "5e317ba0e7120a0012cdd33a62356135f3e18af837ca868294e7a92f2670492c" //
    "0996538360b375294e47313af78418aa262c96cc2986332f7107afd50c53443c" //
    "97161858363bb821625ba209dd40aac3bc48f4c8069a2535040436f799421da2" //
    "05f5b729f31a7e1469883d07bac1b62a6cbc7811646b51134cf27b307fa3a61c" //
    "f9cc0b6393c0859f91abc734ec9aa573375674134de65bfedb39f5e546cbf0cd" //
    "98fc5c16b36408ec058a5142035abae46594bb2a5fb1bacfb648515b6672ad04" //
    "a88239bcfe4c4dcab768ab9294cda37716e62fc08c4e0c1aba58565919e19b17" //
    "b795f3a37a3475a499131fee57b7aaf8b7fae64207d4b2e32632e4632920278e" //
    "db864d61d4b1e8c62a2bd42dc980475e1ccf9061c64b573bad7ba2f799c5a370" //
    "54ef3586be94056a49712ce94743c3236937053974c9b8e274f6d7a0b0d427f5" //
    "65a37c9aacb0242e7c2c86d01630c8627373ea951325476c1a617a845749582e" //
    "93c724b4c032b8106fe4f101d99baa5e4b9f3dfa8205279c2927834b6412b73c" //
    "84e9f3a5e398aa5f0456de89a10f381d840c19ef92b4ffd96da90566c51ab5e8" //
    "eb7adc5444a76b59a61cbfde1b889e744d1e389b90eb5bf1888e7c42accf28c5" //
    "c34a63e0e36e64e99636b07ae6255f1bf980a887cd65f2467eab30071533f4d0" //
    "b1f454811c3303176a9e8d4140f57b538d89b794d7c069050637f9a7ed6badb2" //
    "a910064b21cdda813fd4cf2cdccdf58cbad33c3777a930eb9aa4a2bb1cd22c7b" //
    "3ba17b6905a8fe96875de00c34757202581823250133915acc659559215e5490" //
    "263975225f29ac8aca24cc6888a4d77927687a69344a57ac819e7780a7aba782" //
    "ba0af0886826d20040b537719c87d99aa4b4601acfa7cfa61bba07ecc9c3a75c" //
    "e3b01e0a163f1b8ed4d9ad2ae714111a25290cdd167d42f6f56b767583f78cac";

/** One ML-KEM-768 kit, so a check is written once and run against each. */
struct mlkem768_backend_t {
    char const* name;

    /** Which capabilities must be runnable here. */
    sz_capability_t capability;

    /** Empty for a kit this build left out, like the two below. */
    void (*generate)(span<byte_t, mlkem768_public_size_k>, span<byte_t, mlkem768_private_size_k>,
                     span<byte_t const, mlkem768_seed_size_k>) noexcept;
    bool (*encapsulate)(span<byte_t, mlkem768_ciphertext_size_k>, span<byte_t, mlkem768_shared_size_k>,
                        span<byte_t const, mlkem768_public_size_k>,
                        span<byte_t const, mlkem768_shared_size_k>) noexcept;
    bool (*decapsulate)(span<byte_t, mlkem768_shared_size_k>, span<byte_t const, mlkem768_ciphertext_size_k>,
                        span<byte_t const, mlkem768_private_size_k>) noexcept;
};

template <typename kit_type_>
constexpr mlkem768_backend_t mlkem768_row_of(char const* name) noexcept {
    if constexpr (kit_type_::compiled_k)
        return {name, kit_type_::capability_k, kit_type_::generate, kit_type_::encapsulate, kit_type_::decapsulate};
    else return {name, kit_type_::capability_k, nullptr, nullptr, nullptr};
}

/*  The baseline leads as the reference every candidate is compared with. */
static mlkem768_backend_t const mlkem768_backends_k[] = {
    mlkem768_row_of<serial_mlkem768_kit_t>("serial"), mlkem768_row_of<haswell_mlkem768_kit_t>("haswell"),
    mlkem768_row_of<neon_mlkem768_kit_t>("neon"),     mlkem768_row_of<powervsx_mlkem768_kit_t>("powervsx"),
    mlkem768_row_of<rvv_mlkem768_kit_t>("rvv"),
};

/** The ML-KEM-768 backend every other one is checked against. */
static mlkem768_backend_t const& mlkem768_reference_k = mlkem768_backends_k[0];

/** Where the encapsulation key sits inside a decapsulation key, after the 1152-byte K-PKE key and
 *  ahead of its hash and the rejection seed, FIPS 203 Algorithm 16. */
static constexpr std::size_t mlkem768_embedded_public_offset_k = mlkem768_private_size_k - mlkem768_public_size_k -
                                                                 2 * mlkem768_shared_size_k;

#pragma endregion Fixtures

#pragma region Known Answers

static void test_x25519() {

    // RFC 7748 §5.2: k = u = 9, then k = X25519(k, u). The trip counts are the specification's
    // own, so they are fixed rather than scaled.
    byte_t scalar[x25519_key_size_k] {}, point[x25519_key_size_k] {};
    scalar[0] = byte_t {9}, point[0] = byte_t {9};

    byte_t after_one[x25519_key_size_k];
    expect_true(x25519_multiply_serial(after_one, scalar, point));
    expect_equal_bytes(after_one, "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079");

    for (std::size_t iteration = 0; iteration != 1000; ++iteration) {
        byte_t next[x25519_key_size_k];
        [[maybe_unused]] bool const usable = x25519_multiply_serial(next, scalar, point);
        std::memcpy(point, scalar, x25519_key_size_k);
        std::memcpy(scalar, next, x25519_key_size_k);
    }
    expect_equal_bytes(scalar, "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51");

    // RFC 7748 vector 1 and Wycheproof tcId=100 hold the same key, before and after clamping.
    byte_t raw_scalar[x25519_key_size_k], clamped_scalar[x25519_key_size_k], shared_point[x25519_key_size_k];
    expect_true(from_hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
                         {raw_scalar, raw_scalar + x25519_key_size_k}));
    expect_true(from_hex("a046e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449a44",
                         {clamped_scalar, clamped_scalar + x25519_key_size_k}));
    expect_true(from_hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
                         {shared_point, shared_point + x25519_key_size_k}));

    byte_t from_raw[x25519_key_size_k], from_clamped[x25519_key_size_k];
    expect_true(x25519_multiply_serial(from_raw, raw_scalar, shared_point));
    expect_true(x25519_multiply_serial(from_clamped, clamped_scalar, shared_point));
    expect_equal_bytes(from_raw, from_clamped);
    expect_equal_bytes(from_raw, "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");

    byte_t nine[x25519_key_size_k] {};
    nine[0] = byte_t {9};
    byte_t derived[x25519_key_size_k];
    x25519_derive_public<serial_x25519_kit_t>(derived, nine);
    expect_equal_bytes(derived, "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079");
}

#pragma endregion Known Answers

#pragma region Kit Differential

/**
 *  @brief Every kit compiled into this build, against every vector and along a dependent chain.
 *
 *  The chain matters separately from the vectors: a carry bug a single multiplication hides
 *  compounds once each result feeds the next.
 */
static void test_x25519_kits() {

    for (x25519_backend_t const& backend : x25519_backends_k) {
        if (!runnable_here(backend)) continue;
        for (x25519_vector_t const& vector : x25519_vectors_k) {
            decoded_vector_t const decoded(vector);
            byte_t produced[x25519_key_size_k];
            shared_secret_t const answer = reported(
                backend.multiply(std::span {produced}, std::span {decoded.scalar}, std::span {decoded.point}));
            expect_true(answer == vector.expected, "{} called {} a {} secret, expected {}", backend.name, vector.label,
                        answer, vector.expected);
            expect_equal_bytes(produced, vector.shared_hex);
        }
    }

    // A carry bug one multiplication hides compounds once each result feeds the next, so every
    // backend walks the same dependent chain and must match the reference at every step.
    for (x25519_backend_t const& backend : x25519_backends_k) {
        if (!runnable_here(backend) || &backend == &x25519_reference_k) continue;

        byte_t scalar[x25519_key_size_k] {}, point[x25519_key_size_k] {};
        scalar[0] = byte_t {9}, point[0] = byte_t {9};
        for (std::size_t iteration = 0; iteration != scaled_iterations(100); ++iteration) {
            byte_t expected[x25519_key_size_k], produced[x25519_key_size_k];
            [[maybe_unused]] bool const reference_usable = x25519_reference_k.multiply(
                std::span {expected}, std::span {scalar}, std::span {point});
            [[maybe_unused]] bool const candidate_usable = backend.multiply(std::span {produced}, std::span {scalar},
                                                                            std::span {point});
            expect_true(bytes_equal(produced, expected), "{} left {} at iteration {}", backend.name,
                        x25519_reference_k.name, iteration);
            std::memcpy(point, scalar, x25519_key_size_k);
            std::memcpy(scalar, expected, x25519_key_size_k);
        }
    }

    // A chain walks one narrow path, so independent random scalars and points, the u-coordinate's
    // top bit included, reach limb patterns and carries the chain never does.
    split_mix_generator_t generator {case_stream_key()};
    for (std::size_t iteration = 0; iteration != scaled_iterations(200); ++iteration) {
        byte_t scalar[x25519_key_size_k], point[x25519_key_size_k], expected[x25519_key_size_k];
        for (std::size_t offset = 0; offset != x25519_key_size_k; offset += sizeof(std::uint64_t)) {
            std::uint64_t const scalar_word = generator(), point_word = generator();
            std::memcpy(scalar + offset, &scalar_word, sizeof(scalar_word));
            std::memcpy(point + offset, &point_word, sizeof(point_word));
        }
        shared_secret_t const expected_answer = reported(
            x25519_reference_k.multiply(std::span {expected}, std::span {scalar}, std::span {point}));
        for (x25519_backend_t const& backend : x25519_backends_k) {
            if (!runnable_here(backend) || &backend == &x25519_reference_k) continue;
            byte_t produced[x25519_key_size_k];
            shared_secret_t const answer = reported(
                backend.multiply(std::span {produced}, std::span {scalar}, std::span {point}));
            expect_true(answer == expected_answer && bytes_equal(produced, expected), "{} left {} on random input {}",
                        backend.name, x25519_reference_k.name, iteration);
        }
    }
}

/** Whether this machine runs @p capability, as StringZilla detects it. */
[[nodiscard]] static bool runs_here(sz_capability_t capability) noexcept {
    sz_capability_t detected = sz_cap_serial_k;
    if (sz_capabilities_detected_cpu(&detected) != sz_success_k) detected = sz_cap_serial_k;
    return (detected & capability) == capability;
}

/** Fills @p bytes from a pattern seeded by @p seed, so every kit sees the same input. */
static void fill_pattern(span<byte_t> bytes, std::uint64_t seed) noexcept {
    for (std::size_t index = 0; index != bytes.size(); ++index)
        bytes[index] = static_cast<byte_t>((seed * 0x9E3779B97F4A7C15ull + index * 0xBF58476D1CE4E5B9ull) >> 56);
}

/** Digests the same messages, whole and split at a seed-chosen point, through @p kit_type_ and the
 *  serial kit, counting every digest that differs by a single bit. */
template <typename kit_type_>
static void sha256_kit_matches_serial(char const* name) {
    if constexpr (kit_type_::compiled_k) {
        if (!runs_here(kit_type_::capability_k)) return;
        byte_t message[1031];
        for (std::size_t length : {0u, 1u, 55u, 56u, 63u, 64u, 65u, 127u, 128u, 1000u, 1031u}) {
            fill_pattern({message, length}, length);
            auto digest_through = [&](auto init, auto update, auto digest, std::size_t cut, byte_t* out) {
                sz_sha256_state_t state;
                init(&state, nullptr);
                update(&state, reinterpret_cast<sz_cptr_t>(message), cut, nullptr);
                update(&state, reinterpret_cast<sz_cptr_t>(message) + cut, length - cut, nullptr);
                digest(&state, reinterpret_cast<sz_u8_t*>(out), nullptr);
            };
            byte_t expected[32], produced[32];
            std::size_t const cut = length / 3;
            digest_through(serial_sha256_kit_t::init, serial_sha256_kit_t::update, serial_sha256_kit_t::digest, cut,
                           expected);
            digest_through(kit_type_::init, kit_type_::update, kit_type_::digest, cut, produced);
            expect_true(bytes_equal(produced, expected), "{} SHA-256 left serial at {} bytes", name, length);
        }
    }
}

/** Seals the same messages through @p kit_type_ and the serial kit, counting every ciphertext or
 *  tag that differs by a single bit, and every seal the other kit cannot open. */
template <typename kit_type_>
static void aes256_gcm_kit_matches_serial(char const* name) {
    if constexpr (kit_type_::compiled_k) {
        if (!runs_here(kit_type_::capability_k)) return;
        byte_t secret[32], nonce[12], associated[37], text[1031], expected[1031], produced[1031], opened[1031];
        byte_t expected_tag[16], produced_tag[16];
        for (std::size_t length : {0u, 1u, 15u, 16u, 17u, 64u, 255u, 1031u}) {
            fill_pattern(secret, length + 1), fill_pattern(nonce, length + 2);
            fill_pattern(associated, length + 3), fill_pattern({text, length}, length + 4);
            sz_aes256_gcm_key_t serial_key, kit_key;
            serial_aes256_gcm_kit_t::key_init(&serial_key, reinterpret_cast<sz_u8_t const*>(secret), nullptr);
            kit_type_::key_init(&kit_key, reinterpret_cast<sz_u8_t const*>(secret), nullptr);
            std::size_t const associated_length = length % sizeof(associated);
            serial_aes256_gcm_kit_t::encrypt(
                &serial_key, reinterpret_cast<sz_u8_t const*>(nonce), reinterpret_cast<sz_cptr_t>(associated),
                associated_length, reinterpret_cast<sz_cptr_t>(text), length, reinterpret_cast<sz_ptr_t>(expected),
                reinterpret_cast<sz_u8_t*>(expected_tag), nullptr);
            kit_type_::encrypt(&kit_key, reinterpret_cast<sz_u8_t const*>(nonce),
                               reinterpret_cast<sz_cptr_t>(associated), associated_length,
                               reinterpret_cast<sz_cptr_t>(text), length, reinterpret_cast<sz_ptr_t>(produced),
                               reinterpret_cast<sz_u8_t*>(produced_tag), nullptr);
            expect_true(bytes_equal({produced, length}, {expected, length}) && bytes_equal(produced_tag, expected_tag),
                        "{} AES-256-GCM left serial at {} bytes", name, length);
            sz_status_t const verdict = kit_type_::decrypt(
                &kit_key, reinterpret_cast<sz_u8_t const*>(nonce), reinterpret_cast<sz_cptr_t>(associated),
                associated_length, reinterpret_cast<sz_cptr_t>(expected), length, reinterpret_cast<sz_ptr_t>(opened),
                reinterpret_cast<sz_u8_t const*>(expected_tag), nullptr);
            expect_true(verdict == sz_success_k && bytes_equal({opened, length}, {text, length}),
                        "{} AES-256-GCM failed to open serial's seal at {} bytes", name, length);
        }
    }
}

/** Hashes the same texts through @p kit_type_ and the serial kit, counting every hash that differs,
 *  as route and header lookups must land in the same bucket whichever class built them. */
template <typename kit_type_>
static void hash_kit_matches_serial(char const* name) {
    if constexpr (kit_type_::compiled_k) {
        if (!runs_here(kit_type_::capability_k)) return;
        byte_t text[1031];
        for (std::size_t length : {0u, 1u, 15u, 16u, 17u, 31u, 32u, 33u, 63u, 64u, 65u, 255u, 1031u}) {
            fill_pattern({text, length}, length + 5);
            sz_u64_t expected = 0, produced = 0;
            [[maybe_unused]] sz_status_t const reference = uc::http::serial_hash_kit_t::hash(
                reinterpret_cast<sz_cptr_t>(text), length, length * 31, &expected, nullptr);
            [[maybe_unused]] sz_status_t const candidate = kit_type_::hash(reinterpret_cast<sz_cptr_t>(text), length,
                                                                           length * 31, &produced, nullptr);
            expect_true(produced == expected, "{} hash left serial at {} bytes", name, length);
        }
    }
}

/** Derives public keys through @p kit_type_'s comb and its own ladder from the same scalars, the
 *  digit edges first: zero bytes give zero digits, 0x88 bytes ±8 ones, 0x77 bytes no carries. */
template <typename kit_type_>
static void x25519_comb_matches_ladder(char const* name) {
    if constexpr (kit_type_::compiled_k) {
        if (!runs_here(kit_type_::capability_k)) return;
        x25519_fixed_base_t table;
        kit_type_::build_base(table);
        split_mix_generator_t generator {case_stream_key()};
        for (std::size_t iteration = 0; iteration != scaled_iterations(200); ++iteration) {
            byte_t scalar[x25519_key_size_k], expected[x25519_key_size_k], produced[x25519_key_size_k];
            std::uint8_t const edges[] = {0x00, 0x88, 0x77, 0xFF};
            if (iteration < std::size(edges)) std::memset(scalar, edges[iteration], sizeof(scalar));
            else
                for (std::size_t offset = 0; offset != x25519_key_size_k; offset += sizeof(std::uint64_t)) {
                    std::uint64_t const word = generator();
                    std::memcpy(scalar + offset, &word, sizeof(word));
                }
            x25519_derive_public<kit_type_>(std::span {expected}, std::span {scalar});
            kit_type_::multiply_base(std::span {produced}, std::span {scalar}, table);
            expect_true(bytes_equal(produced, expected), "{} comb left its ladder at scalar {}", name, iteration);
        }
    }
}

/** Every SHA-256, AES-256-GCM and hash kit a CPU class may pick, against the serial floor bit for
 *  bit, since each class runs exactly one of them and must agree with a peer running any other. */
static void test_cipher_kits() {
    x25519_comb_matches_ladder<serial_x25519_kit_t>("serial");
    x25519_comb_matches_ladder<haswell_x25519_kit_t>("haswell");
    x25519_comb_matches_ladder<neon_x25519_kit_t>("neon");
    sha256_kit_matches_serial<neonsha_sha256_kit_t>("neonsha");
    sha256_kit_matches_serial<goldmont_sha256_kit_t>("goldmont");
    sha256_kit_matches_serial<powervsx_sha256_kit_t>("powervsx");
    aes256_gcm_kit_matches_serial<icelake_aes256_gcm_kit_t>("icelake");
    aes256_gcm_kit_matches_serial<neonaes_aes256_gcm_kit_t>("neonaes");
    aes256_gcm_kit_matches_serial<westmere_aes256_gcm_kit_t>("westmere");
    aes256_gcm_kit_matches_serial<powervsx_aes256_gcm_kit_t>("powervsx");
    hash_kit_matches_serial<uc::http::icelake_hash_kit_t>("icelake");
    hash_kit_matches_serial<uc::http::skylake_hash_kit_t>("skylake");
    hash_kit_matches_serial<uc::http::neonaes_hash_kit_t>("neonaes");
    hash_kit_matches_serial<uc::http::powervsx_hash_kit_t>("powervsx");
    hash_kit_matches_serial<uc::http::rvv_hash_kit_t>("rvv");
    hash_kit_matches_serial<uc::http::westmere_hash_kit_t>("westmere");
}

/**
 *  @brief Every ML-KEM-768 kit compiled in and runnable here, against the pinned ACVP cases and
 *      against the serial kit on seeded inputs, tampered ciphertexts included.
 *
 *  The full ACVP sweep ran once per kit when mlkem-native was adopted; these cases keep each
 *  verb and both refusals pinned, and the differential keeps the kits interchangeable.
 */
static void test_mlkem768_kits() {

    for (mlkem768_backend_t const& backend : mlkem768_backends_k) {
        if (!backend.generate || !runs_here(backend.capability)) continue;

        for (mlkem768_generate_vector_t const& vector : mlkem768_generate_vectors_k) {
            byte_t seed[mlkem768_seed_size_k], public_key[mlkem768_public_size_k], private_key[mlkem768_private_size_k],
                digest[crypto_t::hash_size_k];
            expect_true(from_hex(vector.seed_hex, seed), "{} has a bad seed literal", vector.label);
            backend.generate(std::span {public_key}, std::span {private_key}, std::span {seed});
            sha256_of(public_key, digest);
            expect_equal_bytes(digest, vector.public_digest_hex);
            sha256_of(private_key, digest);
            expect_equal_bytes(digest, vector.private_digest_hex);
        }

        mlkem768_encapsulate_vector_t const& exchange = mlkem768_encapsulate_vector_k;
        byte_t private_key[mlkem768_private_size_k], coins[mlkem768_shared_size_k];
        expect_true(from_hex(exchange.private_hex, private_key), "{} has a bad key literal", exchange.label);
        expect_true(from_hex(exchange.coins_hex, coins), "{} has a bad coins literal", exchange.label);
        span<byte_t const, mlkem768_public_size_k> const public_key =
            std::span {private_key}.subspan<mlkem768_embedded_public_offset_k, mlkem768_public_size_k>();
        byte_t ciphertext[mlkem768_ciphertext_size_k], shared[mlkem768_shared_size_k], digest[crypto_t::hash_size_k];
        if (!expect_true(backend.encapsulate(std::span {ciphertext}, std::span {shared}, public_key, std::span {coins}),
                         "{} refused {}", backend.name, exchange.label))
            continue;
        sha256_of(ciphertext, digest);
        expect_equal_bytes(digest, exchange.ciphertext_digest_hex);
        expect_equal_bytes(shared, exchange.shared_hex);

        byte_t decapsulated[mlkem768_shared_size_k];
        if (expect_true(backend.decapsulate(std::span {decapsulated}, std::span {ciphertext}, std::span {private_key}),
                        "{} refused its own key for {}", backend.name, exchange.label))
            expect_equal_bytes(decapsulated, exchange.shared_hex);

        // FIPS 203's hash check covers the embedded key's digest, decapsulation's one refusal.
        private_key[mlkem768_private_size_k - 2 * mlkem768_shared_size_k] ^= byte_t {1};
        expect_true(!backend.decapsulate(std::span {decapsulated}, std::span {ciphertext}, std::span {private_key}),
                    "{} accepted a key whose hash check fails", backend.name);

        mlkem768_decapsulate_vector_t const& rejection = mlkem768_rejection_vector_k;
        byte_t rejected_ciphertext[mlkem768_ciphertext_size_k];
        expect_true(from_hex(rejection.private_hex, private_key), "{} has a bad key literal", rejection.label);
        expect_true(from_hex(rejection.ciphertext_hex, rejected_ciphertext), "{} has a bad ciphertext literal",
                    rejection.label);
        if (expect_true(
                backend.decapsulate(std::span {decapsulated}, std::span {rejected_ciphertext}, std::span {private_key}),
                "{} refused {} instead of rejecting implicitly", backend.name, rejection.label))
            expect_equal_bytes(decapsulated, rejection.shared_hex);

        byte_t out_of_range[mlkem768_public_size_k];
        expect_true(from_hex(mlkem768_out_of_range_public_hex_k, out_of_range));
        expect_true(!backend.encapsulate(std::span {ciphertext}, std::span {shared}, std::span {out_of_range},
                                         std::span {coins}),
                    "{} accepted a key that fails the modulus check", backend.name);
    }

    // Seeded keys, coins and tampered ciphertexts reach paths the vectors do not, and every kit
    // must agree with the reference byte for byte, implicit rejections included.
    split_mix_generator_t generator {case_stream_key()};
    for (std::size_t iteration = 0; iteration != scaled_iterations(20); ++iteration) {
        byte_t seed[mlkem768_seed_size_k], coins[mlkem768_shared_size_k];
        fill_pattern(seed, generator());
        fill_pattern(coins, generator());
        byte_t public_key[mlkem768_public_size_k], private_key[mlkem768_private_size_k],
            ciphertext[mlkem768_ciphertext_size_k], shared[mlkem768_shared_size_k],
            tampered[mlkem768_ciphertext_size_k], rejected[mlkem768_shared_size_k];
        mlkem768_reference_k.generate(std::span {public_key}, std::span {private_key}, std::span {seed});
        if (!expect_true(mlkem768_reference_k.encapsulate(std::span {ciphertext}, std::span {shared},
                                                          std::span {public_key}, std::span {coins})))
            continue;
        std::memcpy(tampered, ciphertext, sizeof(tampered));
        tampered[generator() % sizeof(tampered)] ^= static_cast<byte_t>(1u << (generator() % 8));
        if (!expect_true(
                mlkem768_reference_k.decapsulate(std::span {rejected}, std::span {tampered}, std::span {private_key})))
            continue;

        for (mlkem768_backend_t const& backend : mlkem768_backends_k) {
            if (!backend.generate || !runs_here(backend.capability) || &backend == &mlkem768_reference_k) continue;
            byte_t candidate_public[mlkem768_public_size_k], candidate_private[mlkem768_private_size_k],
                candidate_ciphertext[mlkem768_ciphertext_size_k], candidate_shared[mlkem768_shared_size_k];
            backend.generate(std::span {candidate_public}, std::span {candidate_private}, std::span {seed});
            expect_true(bytes_equal(candidate_public, public_key) && bytes_equal(candidate_private, private_key),
                        "{} generated other keys than {} at iteration {}", backend.name, mlkem768_reference_k.name,
                        iteration);
            expect_true(backend.encapsulate(std::span {candidate_ciphertext}, std::span {candidate_shared},
                                            std::span {public_key}, std::span {coins}) &&
                            bytes_equal(candidate_ciphertext, ciphertext) && bytes_equal(candidate_shared, shared),
                        "{} encapsulated apart from {} at iteration {}", backend.name, mlkem768_reference_k.name,
                        iteration);
            expect_true(
                backend.decapsulate(std::span {candidate_shared}, std::span {ciphertext}, std::span {private_key}) &&
                    bytes_equal(candidate_shared, shared),
                "{} decapsulated apart from {} at iteration {}", backend.name, mlkem768_reference_k.name, iteration);
            expect_true(
                backend.decapsulate(std::span {candidate_shared}, std::span {tampered}, std::span {private_key}) &&
                    bytes_equal(candidate_shared, rejected),
                "{} rejected apart from {} at iteration {}", backend.name, mlkem768_reference_k.name, iteration);
        }
    }
}

#pragma endregion Kit Differential

#pragma region Primitives

static void test_hmac() {
    byte_t key_storage[131];
    byte_t data_storage[50];
    byte_t digest[crypto_t::hash_size_k];

    // RFC 4231 §4.2-§4.7, byte for byte: the named reproducer for `-fno-strict-aliasing`, so a
    // digest that drifts here is a miscompile rather than a redesign.
    expect_equal_bytes(hmac_of(run_of({key_storage, key_storage + 20}, byte_t {0x0b}), byte_span("Hi There"), digest),
                       "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");

    expect_equal_bytes(hmac_of(byte_span("Jefe"), byte_span("what do ya want for nothing?"), digest),
                       "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

    expect_equal_bytes(hmac_of(run_of({key_storage, key_storage + 20}, byte_t {0xaa}),
                               run_of({data_storage, data_storage + 50}, byte_t {0xdd}), digest),
                       "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe");

    expect_equal_bytes(hmac_of(run_of({key_storage, key_storage + 131}, byte_t {0xaa}),
                               byte_span("Test Using Larger Than Block-Size Key - Hash Key First"), digest),
                       "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");

    span<byte_t const> const cached_key = run_of({key_storage, key_storage + 40}, byte_t {0x5a});
    crypto_t::hmac_sha256_t cached;
    cached.reset(cached_key);
    for (char const* message : {"", "a", "the quick brown fox", "0123456789012345678901234567890123456789"}) {
        span<byte_t const> const data = byte_span(message);
        byte_t reused[crypto_t::hash_size_k], fresh[crypto_t::hash_size_k];
        cached.compute(data, {}, reused);
        crypto_t::hmac_sha256(cached_key, data, fresh);
        expect_equal_bytes(reused, fresh);
    }

    byte_t joined[17];
    std::memcpy(joined, "chaining-material", 17);
    crypto_t::hmac_sha256_t split_hmac;
    split_hmac.reset(run_of({key_storage, key_storage + 32}, byte_t {0x0b}));
    byte_t split[crypto_t::hash_size_k];
    split_hmac.compute(byte_span("chaining"), byte_span("-material"), split);
    expect_equal_bytes(split, hmac_of(run_of({key_storage, key_storage + 32}, byte_t {0x0b}), joined, digest));
}

static void test_hkdf() {
    byte_t digest[crypto_t::hash_size_k];
    byte_t material_storage[22];
    span<byte_t const> const material = run_of({material_storage, material_storage + 22}, byte_t {0x0b});

    // Noise's HKDF is RFC 5869 with an empty info string, so the published key applies unchanged.
    byte_t const salt_storage[] = {byte_t {0x00}, byte_t {0x01}, byte_t {0x02}, byte_t {0x03}, byte_t {0x04},
                                   byte_t {0x05}, byte_t {0x06}, byte_t {0x07}, byte_t {0x08}, byte_t {0x09},
                                   byte_t {0x0a}, byte_t {0x0b}, byte_t {0x0c}};
    expect_equal_bytes(hmac_of(salt_storage, material, digest),
                       "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");

    // With an empty info string, RFC 5869's T(1) reduces to HMAC(PRK, 0x01).
    byte_t chaining_key[crypto_t::hash_size_k];
    for (std::size_t index = 0; index != crypto_t::hash_size_k; ++index)
        chaining_key[index] = static_cast<byte_t>(index);

    byte_t outputs[3][crypto_t::hash_size_k];
    crypto_t::hkdf_sha256(chaining_key, material, 2, outputs);

    byte_t pseudo_random_key[crypto_t::hash_size_k];
    crypto_t::hmac_sha256(chaining_key, material, pseudo_random_key);
    byte_t const one = byte_t {0x01};
    byte_t expected[crypto_t::hash_size_k];
    crypto_t::hmac_sha256(pseudo_random_key, {&one, &one + 1}, expected);
    expect_equal_bytes(outputs[0], expected);

    byte_t empty_chaining_key[crypto_t::hash_size_k] {};
    byte_t chained[3][crypto_t::hash_size_k];
    crypto_t::hkdf_sha256(empty_chaining_key, {}, 2, chained);

    crypto_t::hmac_sha256(empty_chaining_key, {}, pseudo_random_key);
    byte_t const two = byte_t {0x02};
    crypto_t::hmac_sha256_t chaining_hmac;
    chaining_hmac.reset(pseudo_random_key);
    chaining_hmac.compute(chained[0], {&two, &two + 1}, expected);
    expect_equal_bytes(chained[1], expected);
    expect_true(!bytes_equal(chained[0], chained[1]));

    byte_t two_outputs[3][crypto_t::hash_size_k] {};
    byte_t three_outputs[3][crypto_t::hash_size_k] {};
    crypto_t::hkdf_sha256(empty_chaining_key, {}, 2, two_outputs);
    crypto_t::hkdf_sha256(empty_chaining_key, {}, 3, three_outputs);
    expect_equal_bytes(two_outputs[0], three_outputs[0]);
    expect_equal_bytes(two_outputs[1], three_outputs[1]);
    expect_true(all_zero(two_outputs[2]));
    expect_true(!all_zero(three_outputs[2]));
}

static void test_entropy() {
    // Not a statistical test - proof the platform call is wired, since zeros here would silently
    // destroy every ephemeral key.
    byte_t first[32] {}, second[32] {};
    expect_true(system_entropy_kit_t::fill(first) == secure_tunnel_fault_t::none_k);
    expect_true(system_entropy_kit_t::fill(second) == secure_tunnel_fault_t::none_k);
    expect_true(!all_zero(first));
    expect_true(!bytes_equal(first, second));
}

#pragma endregion Primitives

void run_crypto_cases() {
    run_test_case("run_crypto_cases", [] {
        test_hmac();
        test_hkdf();
        test_entropy();
        test_x25519();
        test_x25519_kits();
        test_mlkem768_kits();
        test_cipher_kits();
    });
}

} // namespace unum::ucall::test::tunnel
