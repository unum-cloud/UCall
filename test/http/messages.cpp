/**
 *  @file test/http/messages.cpp
 *  @author Ash Vardanian
 *  @date November 5, 2026
 *  @brief Seeded fragmentation of the request framing and of URLs and redirects, through the
 *      oracles the libFuzzer harnesses share.
 */
#undef NDEBUG // ! A test's oracle must stay live in every build

#include <string> // `std::string`

#include "harness.hpp"    // `expect_true`, `scaled_iterations`, `mutate`
#include "properties.hpp" // `check_http_fragmentation`, `check_url`, `check_redirect_join`

namespace unum::ucall::test::http {

using namespace unum::ucall::http;

/** Requests every framing reaches: declared lengths, chunks with extensions and trailers, and
 *  a second request pipelined behind the first. */
static constexpr std::string_view request_seeds_k[] {
    "GET /echo HTTP/1.1\r\nHost: a\r\n\r\n",
    "POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nhello",
    "POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6;x=y\r\n world\r\n0\r\n\r\n",
    "POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nTrailer: v\r\nOther: " //
    "w\r\n\r\n",
    "POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nhiGET /b HTTP/1.1\r\nHost: a\r\n\r\n",
    "GET /echo HTTP/1.0\r\nConnection: keep-alive\r\n\r\n",
};

static void test_framing_fragmentation(split_mix_generator_t& generator) {
    for (std::size_t iteration = 0; iteration != scaled_iterations(20000); ++iteration) {
        std::string const wire = mutate(std::string(request_seeds_k[generator.below(std::size(request_seeds_k))]),
                                        generator);
        std::size_t cuts[8];
        std::size_t const count = generator.below(9);
        // Cuts slide into place as drawn; `std::sort` over this array trips GCC's bounds analysis.
        for (std::size_t index = 0; index != count; ++index) {
            std::size_t const cut = generator.below(wire.size() + 1);
            std::size_t slot = index;
            for (; slot && cuts[slot - 1] > cut; --slot) cuts[slot] = cuts[slot - 1];
            cuts[slot] = cut;
        }
        std::size_t const found = check_http_fragmentation(byte_span(wire), {cuts, count}, http_role_t::request_k);
        expect_true(!found, "{} disagreements framing {:?} cut at {} points", found, wire, count);
        if (found) break;
    }
}

#if UCALL_OS_POSIX_
static void test_url_and_redirect(split_mix_generator_t& generator) {
    static constexpr std::string_view url_seeds_k[] {
        "http://127.0.0.1:8080/a/b?q=1#f", "http+noise://[::1]:9/", "http://host", "http://h:1?x", "http://h#frag",
    };
    static constexpr std::string_view location_seeds_k[] {"/c", "c/d", "?only", "../up", "#frag", ":9/x", "@evil/x"};
    for (std::size_t iteration = 0; iteration != scaled_iterations(20000); ++iteration) {
        std::string const url = mutate(std::string(url_seeds_k[generator.below(std::size(url_seeds_k))]), generator);
        std::string const location = mutate(std::string(location_seeds_k[generator.below(std::size(location_seeds_k))]),
                                            generator);
        std::size_t const found = check_url(url) + check_redirect_join("http://127.0.0.1:8080/a/b?q=1", location);
        expect_true(!found, "{} broken promises parsing {:?} or joining {:?}", found, url, location);
        if (found) break;
    }
}
#endif // UCALL_OS_POSIX_

static void test_content_length_overflow() {
    using message_t = property_http_t::http_message_t;
    auto parse_copy = [](std::string_view wire, http_role_t role, message_t& message) {
        std::string scratch {wire};
        return property_http_t::http_parse({reinterpret_cast<byte_t*>(scratch.data()), scratch.size()}, message, role);
    };
    message_t request {};
    expect_true(parse_copy("POST /stream HTTP/1.1\r\nHost: a\r\nContent-Length: 18446744073709551615\r\n\r\n",
                           http_role_t::request_k, request) == http_parse_t::overflow_k &&
                    request.headers_length == 0,
                "unrepresentable request length must refuse before recording headers_length");
    message_t response {};
    expect_true(parse_copy("HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\n", http_role_t::response_k,
                           response) == http_parse_t::overflow_k &&
                    response.headers_length == 0,
                "unrepresentable response length must refuse before recording headers_length");
    message_t head_response {};
    expect_true(parse_copy("HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\n\r\n",
                           http_role_t::head_response_k, head_response) == http_parse_t::complete_k &&
                    head_response.content_length == 0,
                "HEAD response with large content-length must still parse as bodiless");
    message_t smuggled {};
    expect_true(parse_copy("POST /stream HTTP/1.1\r\nHost: a\r\nContent-Length: 18446744073709551615\r\n" //
                           "Transfer-Encoding: chunked\r\n\r\n",
                           http_role_t::request_k, smuggled) == http_parse_t::malformed_k &&
                    smuggled.headers_length == 0,
                "overflow length beside chunked must stay malformed");
}

void run_http_messages_cases() {
    run_test_case("run_http_messages_cases", [] {
        split_mix_generator_t generator {case_stream_key()};
        test_framing_fragmentation(generator);
        test_content_length_overflow();
#if UCALL_OS_POSIX_
        test_url_and_redirect(generator);
#endif
    });
}

} // namespace unum::ucall::test::http
