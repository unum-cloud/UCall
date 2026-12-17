/**
 *  @file test/io/linux_uring612_queue.cpp
 *  @author Ash Vardanian
 *  @date October 19, 2026
 *  @brief The cases all queues and both rings share, on io_uring 6.12 under every admitted class.
 */
#undef NDEBUG // ! A test's oracle must stay live in every build

#include "io/queues.hpp" // `run_queue_cases`, `run_shared_cases`, `run_ring_cases`

namespace unum::ucall::test::io {

void run_linux_uring612_queue_cases() {
    run_queue_cases<linux_uring612_queue_t>(ucall_io_backend_linux_uring612_k,
                                            []<typename queue_type_>(std::string const& label) {
                                                run_shared_cases<queue_type_>(label);
                                                run_ring_cases<queue_type_>(label);
                                            });
}

} // namespace unum::ucall::test::io
