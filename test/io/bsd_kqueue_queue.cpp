/**
 *  @file test/io/bsd_kqueue_queue.cpp
 *  @author Ash Vardanian
 *  @date October 19, 2026
 *  @brief The kqueue queue under every admitted CPU class.
 */
#undef NDEBUG // ! A test's oracle must stay live in every build

#include "ucall/io/bsd_kqueue_queue.hpp" // `bsd_kqueue_queue_t`

#include "io/queues.hpp" // `run_queue_cases`, `run_shared_cases`

namespace unum::ucall::test::io {

void run_bsd_kqueue_queue_cases() {
    run_queue_cases<bsd_kqueue_queue_t>(
        ucall_io_backend_bsd_kqueue_k,
        []<typename queue_type_>(std::string const& label) { run_shared_cases<queue_type_>(label); });
}

} // namespace unum::ucall::test::io
