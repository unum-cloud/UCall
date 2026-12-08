/**
 *  @file include/ucall/io/bsd_kqueue_queue.hpp
 *  @author Ash Vardanian
 *  @date January 13, 2025
 *  @brief kqueue readiness for Apple and FreeBSD sockets, with file reads through AIO: FreeBSD
 *      lands them as @c EVFILT_AIO events, while macOS, whose kqueue reports no AIO completion,
 *      polls each read in flight between its waits.
 */
#pragma once

#include <smashtable/basic_vector.hpp> // `vector`
#include <smashtable/row_search.hpp>   // `serial_row_kit_t`

#include "ucall/io/types.hpp"          // `operation_list_t`, `io_request_t`, `operation_stage_t`, `io_interest_t`
#include "ucall/utilities/sockets.hpp" // `socket_open`, `socket_close`, `socket_reset_on_close`, `monotonic_ns`
#include "ucall/utilities/types.hpp"   // `byte_t`, `descriptor_t`, `span`

#if UCALL_OS_APPLE_ || UCALL_OS_FREEBSD_

#include <sys/event.h> // `kevent`, `EVFILT_READ`
#if UCALL_OS_FREEBSD_
#include <aio.h> // `aio_read`, `aiocb`
#else
#include "ucall/io/polled_file_reads.hpp" // `polled_file_reads`
#endif

namespace unum::ucall::io {

using utilities::byte_t;
using utilities::descriptor_t;
using utilities::monotonic_ns;
using utilities::socket_close;
using utilities::socket_open;
using utilities::socket_reset_on_close;
using utilities::span;

/** Each descriptor stays registered edge-triggered until @c close_socket or a close request, aimed
 *  at its latest operation in each direction; file reads land through the readiness queue where
 *  the kernel offers asynchronous reads, and zero-copy sends copy, so their releases complete as
 *  soon as they are submitted. */
template <typename allocator_type_, template <typename> class atomic_ref_template_, typename row_kit_type_>
struct kqueue_readiness;

template <typename allocator_type_ = st::default_allocator<byte_t>,
          template <typename> class atomic_ref_template_ = fu::standard_atomic_ref,
          typename row_kit_type_ = st::serial_row_kit_t>
struct bsd_kqueue_queue {
    using allocator_t = allocator_type_;
    template <typename other_allocator_, template <typename> class other_atomic_ref_, typename other_row_kit_>
    using rebind = bsd_kqueue_queue<other_allocator_, other_atomic_ref_, other_row_kit_>;
    static constexpr ucall_io_backend_t backend_k = ucall_io_backend_bsd_kqueue_k;
    static constexpr io_receive_memory_t receive_memory_k = io_receive_memory_t::submitter_k;
    template <typename value_type_>
    using rebound_allocator = typename std::allocator_traits<allocator_t>::template rebind_alloc<value_type_>;
    struct operation_t {

        /** The request the record holds, or null while it is free. */
        io_request_t* request {};

        /** The next record on the free, fresh, ready or landed list holding this one. */
        unsigned next {absent_k};

        /** Whether the request is untouched, has started connecting, or was cancelled. */
        operation_stage_t stage {operation_stage_t::fresh_k};

        /** Whether the record waits on readiness or on its AIO read, or was woken to retry. */
        io_interest_t interest {io_interest_t::unarmed_k};
    };
    static_assert(sizeof(operation_t) <= 64,
                  "a queue slot fits one cache line, so starting or finishing an operation touches one line");

    /** The deadline position and landed result of each record, read at every attempt and finish. */
    struct operation_cold_t {

        /** The record's position in @c timed while its request has a deadline, else @c absent_k. */
        unsigned timed {absent_k};

        /** What a landed file read, or a refused registration, completes with. */
        descriptor_t result {};
    };
    descriptor_t open_socket(int family) noexcept { return socket_open(family); }
    descriptor_t import_socket(descriptor_t descriptor) noexcept { return descriptor; }
    int close_socket(descriptor_t descriptor) noexcept { return socket_close(descriptor); }
    [[nodiscard]] ucall_status_t reset_on_close(descriptor_t descriptor) noexcept {
        return socket_reset_on_close(descriptor);
    }

    /** Every send copies here already. */
    void copy_sends(descriptor_t) noexcept {}
    memory_registration_t register_memory(span<byte_t>) noexcept { return {}; }
    void release(io_completion_t const&) noexcept {}
    ucall_status_t cancel(io_request_t& request) noexcept {
        unsigned const index = request.operation_index;
        if (index >= operations.size() || operations[index].request != &request) return ucall_status_not_found_k;
        tally<atomic_ref_template_>(statistics.cancellations);
        // A landing file read keeps its buffer until the kernel answers, then reports it.
        operations[index].stage = operation_stage_t::cancelled_k;
        if (operations[index].interest == io_interest_t::armed_k) readiness_wake(*this, index);
        return ucall_status_success_k;
    }
    explicit bsd_kqueue_queue(allocator_t const& allocator = {}) noexcept
        : operations(rebound_allocator<operation_t> {allocator}), cold(rebound_allocator<operation_cold_t> {allocator}),
          timed(rebound_allocator<unsigned> {allocator}), readiness(allocator) {}
    bsd_kqueue_queue(bsd_kqueue_queue const&) = delete;
    bsd_kqueue_queue& operator=(bsd_kqueue_queue const&) = delete;
    bsd_kqueue_queue(bsd_kqueue_queue&&) = delete;
    bsd_kqueue_queue& operator=(bsd_kqueue_queue&&) = delete;

    /** Records indexed by @c operation_index, each free or carrying one submitted request. */
    st::vector<operation_t, rebound_allocator<operation_t>> operations {};

    /** The cold half of each record, parallel to @c operations. */
    st::vector<operation_cold_t, rebound_allocator<operation_cold_t>> cold {};

    /** The records whose request has a deadline, which every poll scans. */
    st::vector<unsigned, rebound_allocator<unsigned>> timed {};

    /** The kqueue, and on FreeBSD the AIO blocks of file reads. */
    kqueue_readiness<allocator_t, atomic_ref_template_, row_kit_type_> readiness {};

    /** Records carrying no request. */
    operation_list_t free_operations;

    /** Records submitted and not yet attempted. */
    operation_list_t fresh_operations;

    /** Records woken by readiness, a cancel or a deadline, awaiting their next attempt. */
    operation_list_t ready_operations;

    /** Records whose file read or refused registration landed, awaiting collection. */
    operation_list_t completed_operations;

    /** Records carrying a request, from its submit to its completion. */
    std::size_t taken_operations {};

    /** What every poll answers once a submit found no record free, which the loops' budgets rule
     *  out; zero otherwise. */
    int fault {};

    /** The counters the queue advances for its polling owner. */
    io_statistics_t statistics {};
    operation_list_t& free_list(unsigned) noexcept { return free_operations; }
    operation_cold_t& cold_fields(unsigned index) noexcept { return cold[index]; }

    ucall_status_t open(std::size_t, std::size_t capacity,
                        io_issuer_scope_t = io_issuer_scope_t::one_thread_k) noexcept {
        // Sized first, so after a failed open `stop` walks no operation without a cold record.
        if (st::failed(cold.resize(capacity)) || st::failed(operations.resize(capacity)) ||
            st::failed(timed.reserve(capacity)))
            return ucall_status_out_of_memory_k;
        stop();
        return readiness.open(capacity);
    }
    void submit(io_request_t& request) noexcept {
        auto index = free_operations.pop(operations);
        if (index == absent_k) {
            fault = -ENOBUFS;
            return;
        }
        auto& operation = operations[index];
        operation = {};
        cold[index] = {};
        operation.request = &request;
        request.operation_index = index;
        fresh_operations.push(operations, index);
        if (request.deadline) {
            cold[index].timed = static_cast<unsigned>(timed.size());
            [[maybe_unused]] st::status_t const tracked = timed.push_back(st::assume_reserved, unsigned {index});
        }
        ++taken_operations;
        tally<atomic_ref_template_>(statistics.submissions);
    }
    descriptor_t attempt(unsigned index) noexcept {
        auto& operation = operations[index];
        return readiness.attempt(index, *operation.request, operation.stage, operation.interest, statistics);
    }
    int wait(std::uint64_t nanoseconds) noexcept {
        tally<atomic_ref_template_>(statistics.kernel_enters);
        return readiness.wait(
            nanoseconds,
            [&](unsigned index, descriptor_t descriptor, short events) noexcept {
                readiness_fire(*this, index, descriptor, events);
            },
            [&](unsigned index, descriptor_t result) noexcept {
                if (operations[index].interest != io_interest_t::armed_k) return;
                operations[index].interest = io_interest_t::landing_k;
                readiness_land(*this, index, result);
            },
            [&](unsigned index, descriptor_t result) noexcept { readiness_land(*this, index, result); });
    }
    int poll(span<io_completion_t> completions, io_wait_t wait_policy, std::uint64_t deadline = 0) noexcept {
        return readiness_poll<atomic_ref_template_>(*this, completions, wait_policy, deadline);
    }
    void stop() noexcept {
        fault = 0;
        // File reads still in the kernel write into their buffers until they land.
        readiness.drain_files([&](unsigned, descriptor_t) noexcept {});
        readiness_close_unattempted(*this);
        readiness_reset(*this);
    }
    ~bsd_kqueue_queue() noexcept { stop(); }
};

/** kqueue readiness; FreeBSD reads files through @c aio_read completing as @c EVFILT_AIO events,
 *  while macOS, whose kqueue reports no AIO completion, reads them through AIO it polls between
 *  waits, a vectored read as one @c lio_listio batch per vector run. */
template <typename allocator_type_ = st::default_allocator<byte_t>,
          template <typename> class atomic_ref_template_ = fu::standard_atomic_ref,
          typename row_kit_type_ = st::serial_row_kit_t>
struct kqueue_readiness {
    using allocator_t = allocator_type_;
    template <typename value_type_>
    using rebound_allocator = typename std::allocator_traits<allocator_t>::template rebind_alloc<value_type_>;
#if UCALL_OS_FREEBSD_
    explicit kqueue_readiness(allocator_t const& allocator = {}) noexcept
        : events(rebound_allocator<struct kevent> {allocator}), file_reads(rebound_allocator<aiocb> {allocator}) {}
#else
    explicit kqueue_readiness(allocator_t const& allocator = {}) noexcept
        : events(rebound_allocator<struct kevent> {allocator}), file_reads(allocator) {}
#endif
    kqueue_readiness(kqueue_readiness const&) = delete;
    kqueue_readiness& operator=(kqueue_readiness const&) = delete;
    kqueue_readiness(kqueue_readiness&&) = delete;
    kqueue_readiness& operator=(kqueue_readiness&&) = delete;

    /** The kqueue, or -1 before @c open. */
    int descriptor {-1};

    /** Where @c wait collects the kernel's events, one per record. */
    st::vector<struct kevent, rebound_allocator<struct kevent>> events {};
#if UCALL_OS_FREEBSD_

    /** One per operation, read by the kernel. */
    st::vector<aiocb, rebound_allocator<aiocb>> file_reads {};

    /** File reads the kernel accepted and has not landed, which @c stop waits for. */
    std::size_t file_reads_in_flight {};
#else

    /** The AIO control blocks of file reads in flight, which each wait polls. */
    polled_file_reads<allocator_t> file_reads;
#endif
    ucall_status_t open(std::size_t capacity) noexcept {
        if (st::failed(events.resize(capacity)) || reserve_file_reads(capacity) != ucall_status_success_k)
            return ucall_status_out_of_memory_k;
        descriptor = kqueue();
        if (descriptor >= 0 && fcntl(descriptor, F_SETFD, FD_CLOEXEC) == 0) return ucall_status_success_k;
        return ucall_status_io_k;
    }

    /** Points the @p direction filter of the descriptor at operation @p index,
     *  adding it on first use. */
    int arm(descriptor_t watched, io_direction_t direction, unsigned index, io_statistics_t& statistics) noexcept {
        struct kevent change {};
        short filter = direction == io_direction_t::receive_k ? EVFILT_READ : EVFILT_WRITE;
        EV_SET(&change, static_cast<std::uintptr_t>(watched), filter, EV_ADD | EV_CLEAR, 0, 0,
               reinterpret_cast<void*>(static_cast<std::uintptr_t>(index)));
        tally<atomic_ref_template_>(statistics.kernel_enters);
        return kevent(descriptor, &change, 1, nullptr, 0, nullptr) == 0 ? 0 : -errno;
    }
#if UCALL_OS_FREEBSD_
    ucall_status_t reserve_file_reads(std::size_t capacity) noexcept {
        return st::failed(file_reads.resize(capacity)) ? ucall_status_out_of_memory_k : ucall_status_success_k;
    }

    /** Starts a file read as operation @p index, landing it through @c EVFILT_AIO; a full AIO queue
     *  reads blocking instead. Everything else is a plain syscall. */
    descriptor_t attempt(unsigned index, io_request_t& request, operation_stage_t& stage, io_interest_t& interest,
                         io_statistics_t& statistics) noexcept {
        if (request.operation != io_operation_t::file_read_k &&
            request.operation != io_operation_t::file_read_vectors_k)
            return attempt_io<atomic_ref_template_>(request, stage, interest, statistics);
        if (stage == operation_stage_t::cancelled_k) return -ECANCELED;
        aiocb& block = file_reads[index];
        block = {};
        block.aio_fildes = request.file.handle;
        block.aio_offset = static_cast<off_t>(request.file.offset);
        block.aio_sigevent.sigev_notify = SIGEV_KEVENT;
        block.aio_sigevent.sigev_notify_kqueue = descriptor;
        block.aio_sigevent.sigev_value.sival_ptr = reinterpret_cast<void*>(static_cast<std::uintptr_t>(index));
        int started;
        tally<atomic_ref_template_>(statistics.kernel_enters);
        if (request.operation == io_operation_t::file_read_k) {
            block.aio_buf = request.data;
            block.aio_nbytes = request.length;
            started = aio_read(&block);
        }
        else {
            block.aio_iov = io_vectors(request).data();
            block.aio_iovcnt = static_cast<int>(request.length);
            started = aio_readv(&block);
        }
        if (started == 0) {
            ++file_reads_in_flight;
            tally<atomic_ref_template_>(statistics.file_reads_asynchronous);
            interest = io_interest_t::landing_k;
            return 0;
        }
        if (errno != EAGAIN) return -errno;
        return attempt_io<atomic_ref_template_>(request, stage, interest, statistics);
    }
#else
    ucall_status_t reserve_file_reads(std::size_t capacity) noexcept { return file_reads.reserve(capacity); }

    /** Starts a file read as operation @p index, polled to landing by @c wait; a refusal to queue
     *  reads blocking instead. Everything else is a plain syscall. */
    descriptor_t attempt(unsigned index, io_request_t& request, operation_stage_t& stage, io_interest_t& interest,
                         io_statistics_t& statistics) noexcept {
        bool const single = request.operation == io_operation_t::file_read_k;
        if (!single && request.operation != io_operation_t::file_read_vectors_k)
            return attempt_io<atomic_ref_template_>(request, stage, interest, statistics);
        if (stage == operation_stage_t::cancelled_k) return -ECANCELED;
        io_vector_t const whole {request.data, request.length};
        span<io_vector_t const> const vectors = single ? span<io_vector_t const> {&whole, 1}
                                                       : span<io_vector_t const> {io_vectors(request)};
        descriptor_t result = 0;
        tally<atomic_ref_template_>(statistics.kernel_enters);
        if (!file_reads.start(index, request.file.handle, vectors, request.file.offset, result)) {
            tally<atomic_ref_template_>(statistics.file_reads_blocking);
            return result;
        }
        tally<atomic_ref_template_>(statistics.file_reads_asynchronous);
        interest = io_interest_t::landing_k;
        return 0;
    }
#endif // UCALL_OS_FREEBSD_

    /** Waits up to @p nanoseconds, the maximum meaning forever, reporting readiness to @p fired,
     *  a failed registration to @p errored and a landed file read to @p landed, by operation. */
    template <typename fired_type_, typename errored_type_, typename landed_type_>
    int wait(std::uint64_t nanoseconds, fired_type_&& fired, errored_type_&& errored, landed_type_&& landed) noexcept {
#if !UCALL_OS_FREEBSD_
        // Nothing reports a polled read landing, so the wait stays short while one flies.
        nanoseconds = file_reads.cap_wait(nanoseconds);
#endif
        timespec const duration {static_cast<time_t>(nanoseconds / 1'000'000'000),
                                 static_cast<long>(nanoseconds % 1'000'000'000)};
        int count = kevent(descriptor, nullptr, 0, events.data(),
                           static_cast<int>(fu::min_of<std::size_t>(events.size(), (std::numeric_limits<int>::max)())),
                           nanoseconds == (std::numeric_limits<std::uint64_t>::max)() ? nullptr : &duration);
        if (count < 0) return -errno;
        for (int i = 0; i != count; ++i) {
            auto const index = static_cast<unsigned>(reinterpret_cast<std::uintptr_t>(events[i].udata));
            if (events[i].flags & EV_ERROR) {
                errored(index, -static_cast<descriptor_t>(events[i].data));
                continue;
            }
            if (events[i].filter == EVFILT_READ || events[i].filter == EVFILT_WRITE)
                fired(index, static_cast<descriptor_t>(events[i].ident),
                      static_cast<short>(events[i].filter == EVFILT_READ ? POLLIN : POLLOUT));
            else land_file_read(index, landed);
        }
#if !UCALL_OS_FREEBSD_
        file_reads.reap(landed);
#endif
        return count;
    }
#if UCALL_OS_FREEBSD_
    template <typename landed_type_>
    void land_file_read(unsigned index, landed_type_& landed) noexcept {
        aiocb& block = file_reads[index];
        ssize_t const result = aio_return(&block);
        --file_reads_in_flight;
        landed(index, result >= 0 ? static_cast<descriptor_t>(result) : -errno);
    }

    /** Waits for every file read still in the kernel, handing each to @p landed. */
    template <typename landed_type_>
    void drain_files(landed_type_&& landed) noexcept {
        while (file_reads_in_flight) {
            struct kevent event {};
            if (kevent(descriptor, nullptr, 0, &event, 1, nullptr) == 1 && event.filter == EVFILT_AIO)
                land_file_read(static_cast<unsigned>(reinterpret_cast<std::uintptr_t>(event.udata)), landed);
        }
    }
#else
    template <typename landed_type_>
    void land_file_read(unsigned, landed_type_&) noexcept {}

    /** Waits for every polled file read still in the kernel, handing each to @p landed. */
    template <typename landed_type_>
    void drain_files(landed_type_&& landed) noexcept {
        file_reads.drain(landed);
    }
#endif // UCALL_OS_FREEBSD_
    ~kqueue_readiness() noexcept {
        if (descriptor >= 0) close(descriptor);
    }
};
using bsd_kqueue_queue_t = bsd_kqueue_queue<>;

} // namespace unum::ucall::io

#endif // UCALL_OS_APPLE_ || UCALL_OS_FREEBSD_
