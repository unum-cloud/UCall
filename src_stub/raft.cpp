/**
 *  @file src_stub/raft.cpp
 *  @author Ash Vardanian
 *  @date December 13, 2026
 *  @brief The stand-in's Raft verbs: arguments are checked as the library checks them, and no
 *      group opens, as the stand-in serves no network.
 */
#include "lib.hpp"

using namespace unum::ucall::stub;

extern "C" {

void ucall_raft_init(ucall_raft_init_t* arguments) {
    if (!arguments) return;
    if (arguments->group) *arguments->group = nullptr;
    if (!admit(arguments->server, arguments->outcome)) return;
    if (arguments->server->lifetime.closed<atomic_ref>())
        return publish(arguments->outcome, ucall_status_uninitialized_k);
    bool replicas_valid = arguments->replicas && arguments->replicas_count &&
                          arguments->replica_id < arguments->replicas_count;
    for (std::size_t replica = 0; replicas_valid && replica != arguments->replicas_count; ++replica)
        replicas_valid = arguments->replicas[replica].data && arguments->replicas[replica].length;
    bool const secured = arguments->security == ucall_security_noise_kk_k;
    if (!arguments->group || !replicas_valid || !arguments->directory.data || !arguments->directory.length ||
        (secured && (!arguments->noise_private_key || !arguments->noise_replica_keys)))
        return publish(arguments->outcome, ucall_status_invalid_argument_k);
    publish(arguments->outcome, ucall_status_unsupported_k, no_network_k);
}

void ucall_raft_propose(ucall_raft_propose_t* arguments) {
    if (!arguments) return;
    if (arguments->generation) *arguments->generation = 0;
    publish(arguments->outcome, ucall_status_uninitialized_k);
}

void ucall_raft_take_committed(ucall_raft_take_committed_t* arguments) {
    if (!arguments) return;
    if (arguments->written) *arguments->written = 0;
    publish(arguments->outcome, ucall_status_uninitialized_k);
}

void ucall_raft_describe(ucall_raft_describe_t* arguments) {
    if (arguments) publish(arguments->outcome, ucall_status_uninitialized_k);
}

/** No group ever opens here, so only @c NULL reaches these. */
void ucall_raft_close(ucall_raft_group_t) {}
void ucall_raft_free(ucall_raft_group_t) {}

} // extern "C"
