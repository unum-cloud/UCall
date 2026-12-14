/**
 *  @file cpp/ucall/raft.hpp
 *  @author Ash Vardanian
 *  @date December 14, 2026
 *  @brief Raft groups a server's event loop hosts: commands proposed through deferred calls, and
 *      committed entries taken in log order.
 *
 *  A group advances whenever its loop's server polls, so its owner calls it on that loop's thread
 *  between rounds, and a proposal finishes on that thread too.
 */
#pragma once
#if defined(UCALL_HEADER_ONLY) && UCALL_HEADER_ONLY
#error "The UCall C++ SDK links the library; link ucall::cpp, not ucall::header"
#endif

#include <cstddef> // `std::size_t`, `std::byte`

#include <array>       // `std::array`
#include <span>        // `std::span`
#include <string_view> // `std::string_view`
#include <utility>     // `std::move`

#include "ucall/raft.h"
#include "ucall/server.hpp" // `server_t`
#include "ucall/types.hpp"  // `status_t`, `expected`, `deferred`, `owner`, `answered_`, `bytes_view`

namespace unum::ucall {

/** How a group's datagrams travel: plaintext, or secured under Noise KK's pairwise keys, from this
 *  replica's private key and every replica's public key in replica order. */
struct raft_security_t {
    ucall_security_t security = ucall_security_none_k;
    ucall_noise_key_t const* noise_private_key = nullptr;
    std::span<ucall_noise_key_t const> noise_replica_keys {};
};

/** An election term, growing with every election. */
using raft_term_t = ucall_raft_term_t;

/** A log generation: 1 for the first entry, 0 for none. */
using raft_generation_t = ucall_raft_generation_t;

/** A replica's place in its group's replica list, counting from zero. */
using raft_replica_id_t = ucall_raft_replica_id_t;

/** Sixteen bytes naming one proposal, so a retry finds the entry its first attempt appended. */
using raft_proposal_id_t = ucall_raft_proposal_id_t;

/** A replica's part in its group. */
using raft_role_t = ucall_raft_role_t;

/** What a replica knows of its group. */
using raft_description_t = ucall_raft_description_t;

/** One committed entry, its command a view into the group's log until the next proposal or round
 *  of its loop. */
using raft_entry_t = ucall_raft_entry_t;

/** One replica of a Raft group, hosted by one event loop of a server, freed before that server. */
class raft_group_t {
    owner<ucall_raft_group_t, ucall_raft_free> owner_ {};

  public:
    /** Opens this replica of the group of @p replicas on loop @p event_loop of @p server, before
     *  that loop's first poll, replaying the log in @p directory. It takes the server's C handle,
     *  which @c server_t::handle() answers, so a program holding only that handle opens a group
     *  too, and the replicas as views the caller keeps, as a list sized at run time arrives. */
    static expected<raft_group_t> make(ucall_server_t server, std::size_t event_loop,
                                       std::span<ucall_bytes_view_t const> replicas, raft_replica_id_t replica_id,
                                       std::string_view directory, raft_security_t const& raft_security = {}) noexcept {
        if (!raft_security.noise_replica_keys.empty() && raft_security.noise_replica_keys.size() != replicas.size())
            return {{}, status_t {status_code_t::invalid_argument_k, "Every replica needs one public key"}};
        raft_group_t group;
        ucall_raft_init_t arguments {.group = group.owner_.handle_field(),
                                     .server = server,
                                     .event_loop = event_loop,
                                     .replicas = replicas.data(),
                                     .replicas_count = replicas.size(),
                                     .replica_id = replica_id,
                                     .directory = bytes_view(directory),
                                     .security = raft_security.security,
                                     .noise_private_key = raft_security.noise_private_key,
                                     .noise_replica_keys = raft_security.noise_replica_keys.data()};
        status_t const status = answered_<status_t>([&](ucall_outcome_t* outcome, outputs<void>*) noexcept {
            arguments.outcome = outcome;
            ucall_raft_init(&arguments);
        });
        if (status.failed()) return {{}, status};
        return {std::move(group)};
    }

    /** Opens a replica of the group of the @p replicas a literal lists, lowered on the stack. */
    template <std::size_t count_>
    static expected<raft_group_t> make(ucall_server_t server, std::size_t event_loop,
                                       std::string_view const (&replicas)[count_], raft_replica_id_t replica_id,
                                       std::string_view directory, raft_security_t const& raft_security = {}) noexcept {
        std::array<ucall_bytes_view_t, count_> lowered {};
        for (std::size_t index = 0; index != count_; ++index) lowered[index] = bytes_view(replicas[index]);
        return make(server, event_loop, lowered, replica_id, directory, raft_security);
    }

    ucall_raft_group_t handle() const noexcept { return owner_.handle(); }

    /** Appends @p command under @p proposal_id, a call final with its generation once a majority
     *  stored it, or with a refusal at once. The command stays alive until it is final. */
    deferred<raft_generation_t> propose(std::span<std::byte const> command,
                                        raft_proposal_id_t const& proposal_id) noexcept {
        return deferred<raft_generation_t>([&](ucall_outcome_t* outcome, outputs<raft_generation_t>* written) noexcept {
            ucall_raft_propose_t arguments {
                .group = owner_.handle(),
                .outcome = outcome,
                .command = {reinterpret_cast<ucall_byte_t const*>(command.data()), command.size()},
                .proposal_id = &proposal_id,
                .generation = &written->value};
            ucall_raft_propose(&arguments);
        });
    }

    /** Takes the next committed entries into the front of @p storage, each once and in log order;
     *  none once the group is closed. */
    std::span<raft_entry_t const> take_committed(std::span<raft_entry_t> storage) noexcept {
        std::size_t written = 0;
        ucall_raft_take_committed_t arguments {.group = owner_.handle(),
                                               .entries = storage.data(),
                                               .capacity = storage.size(),
                                               .written = &written};
        [[maybe_unused]] status_t const status = answered_<status_t>(
            [&](ucall_outcome_t* outcome, outputs<void>*) noexcept {
                arguments.outcome = outcome;
                ucall_raft_take_committed(&arguments);
            });
        return storage.first(written);
    }

    /** This replica's term, role, leader and generations. */
    expected<raft_description_t> describe() const noexcept {
        raft_description_t description {};
        ucall_raft_describe_t arguments {.group = owner_.handle(), .description = &description};
        status_t const status = answered_<status_t>([&](ucall_outcome_t* outcome, outputs<void>*) noexcept {
            arguments.outcome = outcome;
            ucall_raft_describe(&arguments);
        });
        if (status.failed()) return {{}, status};
        return {description};
    }
};

} // namespace unum::ucall
