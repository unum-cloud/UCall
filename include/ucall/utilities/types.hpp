/**
 *  @file include/ucall/utilities/types.hpp
 *  @author Ash Vardanian
 *  @date January 18, 2023
 *  @brief Platform identities, byte views, and fallible storage primitives.
 */
#pragma once
#include <cstddef> // `std::byte`
#include <cstdint> // `std::intptr_t`
#include <cassert> // `assert`
#include <cstring> // `std::memset`, `std::memcpy`

#include <atomic>      // `std::memory_order`
#include <limits>      // `std::numeric_limits`
#include <memory>      // `std::uninitialized_default_construct`, `std::destroy_n`
#include <span>        // `std::span`, `std::as_bytes`
#include <string_view> // `std::string_view`
#include <type_traits> // `std::is_convertible_v`
#include <utility>     // `std::move`

#include "ucall/types.h" // `UCALL_OS_WINDOWS_`

/*  `<winsock2.h>` has to precede `<windows.h>`, which otherwise drags in the Winsock 1.1
 *  declarations and leaves the socket backends with two incompatible definitions of each. Neither
 *  `NOMINMAX` nor `WIN32_LEAN_AND_MEAN` is set, so a user's own `<windows.h>` reads the same. */
#if UCALL_OS_WINDOWS_
#include <winsock2.h>
#include <windows.h>
#else
#include <pthread.h>
#endif // UCALL_OS_WINDOWS_

#include <forkunion/atomics.hpp>
#include <forkunion/capabilities.hpp>
#include <smashtable/basic_fixed_pool.hpp>
#include <smashtable/basic_vector.hpp>
#include <stringzilla/capabilities.h>

#include "ucall/ucall.h" // `ucall_status_t`, `ucall_outcome_t`, `ucall_bytes_view_t`

namespace unum::ucall {
namespace fu = ashvardanian::forkunion;
namespace st = ashvardanian::smashtable;
} // namespace unum::ucall

namespace unum::ucall::utilities {

/** The base Linux adds to syscall numbers on MIPS and Alpha, so mirrored numbers add it too. */
#if defined(_MIPS_SIM) && _MIPS_SIM == _ABIO32
inline constexpr long linux_syscall_offset_k = 4000;
#elif defined(_MIPS_SIM) && _MIPS_SIM == _ABI64
inline constexpr long linux_syscall_offset_k = 5000;
#elif defined(_MIPS_SIM) && _MIPS_SIM == _ABIN32
inline constexpr long linux_syscall_offset_k = 6000;
#elif defined(__alpha__)
inline constexpr long linux_syscall_offset_k = 110;
#else
inline constexpr long linux_syscall_offset_k = 0;
#endif

/** A page of memory: the window headroom, the portable unbuffered alignment and the registered
 *  slice, as x86, Arm and RISC-V base pages all are. */
inline constexpr std::size_t page_bytes_k = 4096;

/** No index: links, records and borrowers all spell it as the largest 32-bit value. */
inline constexpr std::uint32_t absent_k = (std::numeric_limits<std::uint32_t>::max)();

/** What one server or client may use: the StringZilla kernels its kits run and the ForkUnion
 *  atomics it synchronizes with, picked once at init. */
struct cpu_ceiling_t {
    sz_capability_t strings = sz_cap_serial_k;
    fu::capabilities_t sync = fu::capabilities_unknown_k;
};

/** The one final write to @p outcome: the message, then the status its waiters acquire; waiters
 *  watch the address, so the store notifies nothing. */
template <template <typename> class atomic_ref_template_>
inline void publish(ucall_outcome_t* outcome, ucall_status_t status, char const* message) noexcept {
    if (!outcome) return;
    outcome->message = status == ucall_status_success_k ? nullptr : message;
    atomic_ref_template_<ucall_status_t> {outcome->status}.store(status, std::memory_order_release);
}
template <template <typename> class atomic_ref_template_>
inline void publish(ucall_outcome_t* outcome, ucall_status_t status) noexcept {
    publish<atomic_ref_template_>(outcome, status, ucall_status_name(status));
}

/** Raw storage, with the same width as the C interface's ucall_byte_t. */
using byte_t = std::byte;
static_assert(sizeof(byte_t) == sizeof(ucall_byte_t),
              "C callers pass ucall_byte_t buffers that the library reads as byte_t");

template <typename value_type_, typename allocator_type_>
struct allocator_delete {
    using allocator_t = typename std::allocator_traits<allocator_type_>::template rebind_alloc<value_type_>;
    [[no_unique_address]] allocator_t allocator {};

    void operator()(value_type_* pointer) const noexcept {
        if (!pointer) return;
        auto owner = allocator;
        std::destroy_at(pointer);
        owner.deallocate(pointer, 1);
    }
};

template <typename value_type_, typename allocator_type_>
using allocated_pointer = std::unique_ptr<value_type_, allocator_delete<value_type_, allocator_type_>>;

template <typename value_type_, typename allocator_type_, typename... arguments_types_>
allocated_pointer<value_type_, allocator_type_> allocate_unique(allocator_type_ const& allocator,
                                                                arguments_types_&&... arguments) noexcept {
    static_assert(std::is_nothrow_constructible_v<value_type_, arguments_types_...>,
                  "construction follows the allocation in noexcept code, so a throw would leak the block");
    using deleter_t = allocator_delete<value_type_, allocator_type_>;
    typename deleter_t::allocator_t owner {allocator};
    auto* pointer = owner.allocate(1);
    if (pointer) std::construct_at(pointer, std::forward<arguments_types_>(arguments)...);
    return {pointer, deleter_t {owner}};
}

/**
 *  @brief Picks the first of @p kits_ this build compiled and @p caps_ runs, else @p floor_ - a
 *      ladder's one closing @c >::type, with no nested @c std::conditional_t pile.
 *
 *  Every kit states its own needs: @c capability_k, the capability it runs under, and
 *  @c compiled_k, whether this build includes its body. A kit whose target this build lacks
 *  is a stub of those two members alone, so naming it in a ladder never needs its body.
 */
template <auto caps_, typename floor_, typename... kits_>
struct highest_kit {
    using type = floor_;
};

template <auto caps_, typename floor_, typename head_, typename... tail_>
struct highest_kit<caps_, floor_, head_, tail_...> {
    using type = std::conditional_t<head_::compiled_k && (caps_ & head_::capability_k) != 0, head_,
                                    typename highest_kit<caps_, floor_, tail_...>::type>;
};

static_assert(st::cache_line_bytes_k == fu::default_alignment_k,
              "exchanges pad SmashTable stacks to ForkUnion's line, so both libraries must agree on its width");

/** A native socket descriptor; Winsock handles require pointer width. A polling thread names
 *  itself by the identity its platform reads without entering the kernel; zero names no thread. */
#if UCALL_OS_WINDOWS_
using descriptor_t = std::intptr_t;
using polling_thread_t = DWORD;
inline polling_thread_t current_polling_thread() noexcept { return GetCurrentThreadId(); }
inline bool is_current_thread(polling_thread_t thread) noexcept { return thread == GetCurrentThreadId(); }

/** The handle a file is read through: opened once, overlapped and unbuffered, on the loop's
 *  completion port. */
using native_file_t = HANDLE;
inline native_file_t const invalid_native_file_k = INVALID_HANDLE_VALUE;
#else
using descriptor_t = int;
using polling_thread_t = pthread_t;
inline polling_thread_t current_polling_thread() noexcept { return pthread_self(); }
inline bool is_current_thread(polling_thread_t thread) noexcept { return pthread_equal(thread, pthread_self()); }

/** The descriptor a file is read through. */
using native_file_t = int;
inline constexpr native_file_t invalid_native_file_k = -1;
#endif // UCALL_OS_WINDOWS_
static_assert(sizeof(native_file_t) == sizeof(descriptor_t), "a file open completes as a descriptor's bits");

template <typename element_type_, std::size_t extent_ = std::dynamic_extent>
using span = std::span<element_type_, extent_>;

/** The C view of @p text, pointing into its bytes, which the view does not own. */
inline ucall_bytes_view_t bytes_view(std::string_view text) noexcept {
    return {reinterpret_cast<ucall_byte_t const*>(text.data()), text.size()};
}

/** The text a C view holds, pointing into its bytes; empty for a null view. */
inline std::string_view text_view(ucall_bytes_view_t bytes) noexcept {
    return bytes.length ? std::string_view {reinterpret_cast<char const*>(bytes.data), bytes.length}
                        : std::string_view {};
}

/** The text @p bytes spell, pointing into them. */
inline std::string_view text_view(span<byte_t const> bytes) noexcept {
    return {reinterpret_cast<char const*>(bytes.data()), bytes.size()};
}

/** The bytes behind @p count typed elements at @p data, read-only. */
template <typename value_type_>
span<byte_t const> bytes_of(value_type_ const* data, std::size_t count) noexcept {
    return std::as_bytes(std::span {data, count});
}

/** The bytes behind @p count typed elements at @p data, writable. */
template <typename value_type_>
span<byte_t> bytes_of(value_type_* data, std::size_t count) noexcept {
    return std::as_writable_bytes(std::span {data, count});
}

/** The typed elements behind @p bytes, the inverse of @ref bytes_of and the one place a payload's
 *  bytes are read back as its elements; a trailing partial element is left out. */
template <typename element_type_>
span<element_type_ const> elements_of(span<byte_t const> bytes) noexcept {
    return {reinterpret_cast<element_type_ const*>(bytes.data()), bytes.size() / sizeof(element_type_)};
}

/** The writable typed elements behind @p bytes, for a codec decoding straight into its slice. */
template <typename element_type_>
span<element_type_> elements_of(span<byte_t> bytes) noexcept {
    return {reinterpret_cast<element_type_*>(bytes.data()), bytes.size() / sizeof(element_type_)};
}

/** The bytes of @p text, as queues and tunnels take their input. */
inline span<byte_t const> byte_span(std::string_view text) noexcept { return std::as_bytes(std::span {text}); }

} // namespace unum::ucall::utilities

namespace unum::ucall {
namespace util = utilities;
} // namespace unum::ucall
