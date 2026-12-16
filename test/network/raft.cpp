/**
 *  @file test/network/raft.cpp
 *  @author Ash Vardanian
 *  @date December 13, 2026
 *  @brief Raft groups hosted by servers on loopback: elections, one commit order on every replica,
 *      killed and restarted replicas, foreign replica lists, secured datagrams and faulting sends;
 *      then engines alone, simulated through faults, and mutated datagrams.
 */
#undef NDEBUG // ! A test's oracle must stay live in every build

#include <cstdlib> // `getloadavg`

#include <algorithm>  // `std::sort`, `std::binary_search`, `std::adjacent_find`
#include <array>      // `std::array`
#include <filesystem> // `std::filesystem::temp_directory_path`, `create_directories`, `remove_all`
#include <list>       // `std::list`
#include <optional>   // `std::optional`
#include <span>       // `std::span`
#include <vector>     // `std::vector`

#include <network.hpp>

#include "io/faulting_queue.hpp" // `faulting_network_t`

#if UCALL_OS_POSIX_
#include <unistd.h> // `getpid`
#endif

namespace unum::ucall::test::network {

#if UCALL_OS_POSIX_
#pragma region Fixture

/** The round trip a replica takes before it measures one, as the hosting layer does. */
inline constexpr std::uint64_t initial_round_trip_k = std::uint64_t {linger_microseconds_k} * 1000;

/** Replicas of the groups below: the smallest group that outlives a replica. */
inline constexpr std::size_t group_replicas_k = 3;

/** Initializes a server; @c ucall_server_init or one over a faulting queue. */
using server_init_t = void (*)(ucall_server_init_t*);

#if UCALL_WITH_POSIX
static void faulting_server_init(ucall_server_init_t* init) { io::faulting_network_t::server_t::server_init(init, {}); }
#endif

/** One replica: its server, its group, and every command it took in order. */
struct group_replica_t {
    ucall_server_t server {};
    ucall_raft_group_t group {};
    std::string address {"127.0.0.1:0"};
    std::filesystem::path directory {};
    std::vector<std::string> committed {};
    std::vector<std::uint64_t> generations {};
};

/** One proposal submitted through a replica, kept in place until its outcome is final. */
struct proposal_record_t {
    std::string command;
    std::size_t replica {};
    ucall_outcome_t outcome {};
    std::uint64_t generation {};
};

/** Three servers on loopback, each hosting one replica of a group, polled in turn by one thread. */
struct group_fixture_t {
    sweep_cell_t cell;
    server_init_t init_server;
    std::filesystem::path root;
    std::array<group_replica_t, group_replicas_k> replicas {};
    std::vector<ucall_bytes_view_t> addresses {};

    /** Proposals submitted, each owning the command and the outputs its call writes. */
    std::list<proposal_record_t> proposals {};

    /** Plaintext datagrams, or datagrams secured under each pair's key. */
    ucall_security_t security {ucall_security_none_k};

    /** Every replica's static keys, under KK. */
    std::array<ucall_noise_key_t, group_replicas_k> private_keys {}, public_keys {};

    /** Replicas the group lists, the first of @c replicas. */
    std::size_t size = group_replicas_k;

    group_fixture_t(sweep_cell_t const& cell, server_init_t init_server, char const* stem,
                    ucall_security_t security = ucall_security_none_k, std::size_t size = group_replicas_k)
        : cell(cell), init_server(init_server), security(security), size(size) {
        root = std::filesystem::temp_directory_path() /
               fmt::format("ucall-raft-{}-{}-{}", ::getpid(), stem, ucall_io_backend_name(cell.backend));
        std::filesystem::remove_all(root);
        for (std::size_t index = 0; index != group_replicas_k; ++index) {
            replicas[index].directory = root / fmt::format("replica-{}", index);
            std::filesystem::create_directories(replicas[index].directory);
            ucall_outcome_t outcome {};
            ucall_noise_key_generate_t generate {&outcome, &private_keys[index], &public_keys[index]};
            ucall_noise_key_generate(&generate);
        }
    }
    ~group_fixture_t() {
        for (std::size_t index = 0; index != group_replicas_k; ++index) kill(index);
        std::filesystem::remove_all(root);
    }

    /** Starts replica @p index's server on its address, the same one each time. */
    bool start_server(std::size_t index) {
        group_replica_t& replica = replicas[index];
        ucall_outcome_t outcome {};
        ucall_network_interface_t network_interface {};
        network_interface.address = bytes_view(replica.address);
        network_interface.event_loops = 1;
        network_interface.max_concurrent_connections = 2 * group_replicas_k;
        ucall_server_options_t config {}, resolved {};
        config.interfaces = &network_interface;
        config.interfaces_count = 1;
        config.backend = cell.backend;
        config.cpu_class_ceiling = cell.cpu_class_ceiling;
        ucall_server_init_t init {&replica.server, &outcome, &config, &resolved};
        init_server(&init);
        if (!expect_true(outcome.status == ucall_status_success_k, "server {}: {}", index,
                         ucall_status_name(outcome.status)))
            return false;
        replica.address = std::string(text_view(resolved.interfaces[0].address));
        return true;
    }

    /** Opens replica @p index's group over @p list, answering the status. */
    ucall_status_t open_group(std::size_t index, std::span<ucall_bytes_view_t const> list) {
        group_replica_t& replica = replicas[index];
        std::string const directory = replica.directory.string();
        ucall_outcome_t outcome {};
        ucall_raft_init_t init {&replica.group,
                                &outcome,
                                replica.server,
                                0,
                                list.data(),
                                list.size(),
                                static_cast<ucall_raft_replica_id_t>(index),
                                bytes_view(directory),
                                security,
                                &private_keys[index],
                                public_keys.data()};
        ucall_raft_init(&init);
        replica.committed.clear();
        replica.generations.clear();
        return outcome.status;
    }

    /** Starts every server, then every group over the full replica list. */
    bool start() {
        for (std::size_t index = 0; index != size; ++index)
            if (!start_server(index)) return false;
        addresses.clear();
        for (std::size_t index = 0; index != size; ++index) addresses.push_back(bytes_view(replicas[index].address));
        for (std::size_t index = 0; index != size; ++index)
            if (!expect_true(open_group(index, addresses) == ucall_status_success_k, "group {} refused", index))
                return false;
        return true;
    }

    /** Restarts replica @p index, its log replaying from its directory. */
    bool restart(std::size_t index) {
        return start_server(index) &&
               expect_true(open_group(index, addresses) == ucall_status_success_k, "group {} refused again", index);
    }

    /** Frees replica @p index's group and server, as a crash would end both. */
    void kill(std::size_t index) {
        group_replica_t& replica = replicas[index];
        if (!replica.server) return;
        ucall_raft_free(std::exchange(replica.group, nullptr));
        ucall_server_stop(replica.server);
        ucall_server_stop(replica.server);
        ucall_outcome_t outcome {};
        ucall_server_take_call_t last {replica.server, &outcome, 0, 0};
        ucall_server_take_call(&last);
        ucall_server_free(std::exchange(replica.server, nullptr));
    }

    /** One round of every live replica: a poll, then its committed entries. */
    void pump() {
        for (group_replica_t& replica : replicas) {
            if (!replica.server) continue;
            ucall_outcome_t outcome {};
            ucall_server_take_call_t take {replica.server, &outcome, 0, 1000};
            ucall_server_take_call(&take);
            std::array<ucall_raft_entry_t, 16> entries {};
            for (std::size_t written = entries.size(); written == entries.size();) {
                ucall_raft_take_committed_t take {replica.group, &outcome, entries.data(), entries.size(), &written};
                ucall_raft_take_committed(&take);
                for (std::size_t index = 0; index != written; ++index) {
                    replica.committed.emplace_back(text_view(entries[index].command));
                    replica.generations.push_back(entries[index].generation);
                }
            }
        }
    }

    /** Pumps until @p predicate holds, false once the wait limit passed. */
    template <typename predicate_type_>
    bool pump_until(predicate_type_&& predicate) {
        auto const deadline = steady_clock::now() + wait_limit_k;
        while (!predicate() && steady_clock::now() < deadline) pump();
        return predicate();
    }

    /** Submits @p text through replica @p index, its proposal ID drawn from the command's
     *  number. */
    ucall_status_t propose(std::size_t index, std::string text, std::size_t id_number) {
        proposal_record_t& record = proposals.emplace_back(std::move(text), index);
        // The zero ID is the leaders' own, so numbers count from one.
        ucall_raft_proposal_id_t id {};
        std::size_t const counted = id_number + 1;
        std::memcpy(id, &counted, sizeof(counted));
        ucall_raft_propose_t propose {replicas[index].group, &record.outcome, bytes_view(record.command), &id,
                                      &record.generation};
        ucall_raft_propose(&propose);
        return ucall_outcome_status(&record.outcome);
    }

    /** Commits one more command through replica @p index, answering how long it took in
     *  nanoseconds, or -1 past the wait limit. */
    std::int64_t time_commit(std::size_t index) {
        std::size_t const number = proposals.size();
        auto const started = steady_clock::now();
        if (!expect_true(propose(index, fmt::format("command {}", number), number) == ucall_status_deferred_k,
                         "propose {} refused", number))
            return -1;
        std::size_t const wanted = succeeded() + 1;
        if (!pump_until([&] { return succeeded() == wanted; })) return -1;
        return std::chrono::duration_cast<std::chrono::nanoseconds>(steady_clock::now() - started).count();
    }

    /** Proposals through replica @p index, or through any replica, that committed. */
    std::size_t succeeded(std::size_t index = group_replicas_k) {
        std::size_t total = 0;
        for (proposal_record_t& record : proposals)
            total += (index == group_replicas_k || record.replica == index) &&
                     ucall_outcome_status(&record.outcome) == ucall_status_success_k;
        return total;
    }

    /** Live replicas leading, as their descriptions report. */
    std::size_t leaders() {
        std::size_t count = 0;
        for (group_replica_t const& replica : replicas) {
            if (!replica.group) continue;
            ucall_outcome_t outcome {};
            ucall_raft_description_t description {};
            ucall_raft_describe_t describe {replica.group, &outcome, &description};
            ucall_raft_describe(&describe);
            count += description.role == ucall_raft_role_leader_k;
        }
        return count;
    }

    /** Whether every live replica took @p count commands, the same ones at the same generations. */
    bool agree(std::size_t count) const {
        group_replica_t const* first = nullptr;
        for (group_replica_t const& replica : replicas) {
            if (!replica.server) continue;
            if (replica.committed.size() != count) return false;
            if (!first) first = &replica;
            if (replica.committed != first->committed || replica.generations != first->generations) return false;
        }
        return true;
    }
};

#pragma endregion Fixture

#pragma region Cases

/** Three replicas elect a leader and commit commands submitted through each of them, leader and
 *  followers alike, every replica taking them in one order; a retry finishes at the first attempt's
 *  generation without a second entry, and the same proposal ID with another command is refused. */
static void commit_in_one_order(sweep_cell_t const& cell, server_init_t init_server, char const* stem,
                                ucall_security_t security = ucall_security_none_k) {
    group_fixture_t fixture {cell, init_server, stem, security};
    if (!fixture.start()) return;
    constexpr std::size_t commands_k = 9;
    for (std::size_t number = 0; number != commands_k; ++number)
        expect_true(fixture.propose(number % group_replicas_k, fmt::format("command {}", number), number) ==
                        ucall_status_deferred_k,
                    "propose {} refused", number);
    if (!expect_true(fixture.pump_until([&] { return fixture.succeeded() == commands_k; }),
                     "{} of {} proposals finished", fixture.succeeded(), commands_k))
        return;
    expect_true(fixture.pump_until([&] { return fixture.agree(commands_k); }), "the replicas took different logs");
    std::vector<std::string> sorted = fixture.replicas[0].committed;
    std::sort(sorted.begin(), sorted.end());
    for (std::size_t number = 0; number != commands_k; ++number)
        expect_true(std::binary_search(sorted.begin(), sorted.end(), fmt::format("command {}", number)),
                    "command {} was never committed", number);
    expect_true(fixture.propose(1, "command 4", 4) == ucall_status_deferred_k, "the retry was refused");
    expect_true(fixture.pump_until([&] { return fixture.succeeded() == commands_k + 1; }), "the retry never finished");
    for (std::size_t round = 0; round != 8; ++round) fixture.pump();
    expect_true(fixture.agree(commands_k), "the retry appended a second entry");
    expect_true(fixture.propose(2, "another command", 4) == ucall_status_already_exists_k,
                "a reused proposal ID with another command was accepted");
    // Each replica takes the same proposal twice before either went out, so a follower forwards one
    // while the other waits; both finish, with one entry between them.
    for (std::size_t replica = 0; replica != group_replicas_k; ++replica)
        for (std::size_t copy = 0; copy != 2; ++copy)
            expect_true(fixture.propose(replica, fmt::format("duplicate {}", replica), commands_k + replica) ==
                            ucall_status_deferred_k,
                        "duplicate {} through replica {} refused", copy, replica);
    expect_true(fixture.pump_until([&] { return fixture.succeeded() == commands_k + 1 + 2 * group_replicas_k; }),
                "a duplicate in flight never finished");
    expect_true(fixture.pump_until([&] { return fixture.agree(commands_k + group_replicas_k); }),
                "the duplicates appended other than one entry each");
}

static void test_raft_group_commits_in_one_order(sweep_cell_t const& cell) {
    commit_in_one_order(cell, &ucall_server_init, "order");
}

/** Every replica in turn is killed, so the leader is too: the other two elect if needed and commit
 *  on, and the killed one, restarted on its directory, replays its log and catches up; once all
 *  three are killed and restarted, they agree on the whole log again with no new command. */
static void survive_killed_replicas(sweep_cell_t const& cell, server_init_t init_server, char const* stem,
                                    ucall_security_t security = ucall_security_none_k) {
    group_fixture_t fixture {cell, init_server, stem, security};
    if (!fixture.start()) return;
    std::size_t submitted = 0;
    for (std::size_t killed = 0; killed != group_replicas_k; ++killed) {
        fixture.kill(killed);
        std::size_t const survivor = (killed + 1) % group_replicas_k;
        expect_true(
            fixture.propose(survivor, fmt::format("after killing {}", killed), submitted) == ucall_status_deferred_k,
            "propose after killing {} refused", killed);
        ++submitted;
        if (!expect_true(fixture.pump_until([&] { return fixture.succeeded() == submitted; }),
                         "the survivors of {} committed {} of {}", killed, fixture.succeeded(), submitted))
            return;
        // Votes lost on the way are asked again, so the survivors finish their election.
        expect_true(fixture.pump_until([&] { return fixture.leaders() == 1; }), "the survivors of {} lead {} times",
                    killed, fixture.leaders());
        if (!fixture.restart(killed)) return;
        if (!expect_true(fixture.pump_until([&] { return fixture.agree(submitted); }), "replica {} did not catch up",
                         killed))
            return;
    }
    for (std::size_t killed = 0; killed != group_replicas_k; ++killed) fixture.kill(killed);
    for (std::size_t restarted = 0; restarted != group_replicas_k; ++restarted)
        if (!fixture.restart(restarted)) return;
    expect_true(fixture.pump_until([&] { return fixture.agree(submitted); }),
                "the restarted replicas did not replay the same log");
}

static void test_raft_group_survives_killed_replicas(sweep_cell_t const& cell) {
    survive_killed_replicas(cell, &ucall_server_init, "killed");
}

using raft_group_t = serial_network<uc::io_queues_t>::raft_group_t;

static void serial_server_init(ucall_server_init_t* init) {
    serial_network<uc::io_queues_t>::server_t::server_init(init, {});
}

/** The group of replica @p index of @p fixture, whose servers @ref serial_server_init made. */
static raft_group_t& group_of(group_fixture_t& fixture, std::size_t index) {
    return *static_cast<raft_group_t*>(fixture.replicas[index].group);
}

/** A group of one is its own majority: it leads on its loop's first round, commits alone, and
 *  after a restart leads again at once, replaying its log, while an entry whose sync fails never
 *  commits, as nothing stored it. */
static void test_raft_group_of_one(sweep_cell_t const& cell) {
    group_fixture_t fixture {cell, &serial_server_init, "one", ucall_security_none_k, 1};
    if (!fixture.start()) return;
    fixture.pump();
    expect_true(fixture.leaders() == 1, "a lone replica did not lead on its first round");
    expect_true(fixture.propose(0, "alone", 0) == ucall_status_deferred_k, "propose refused");
    if (!expect_true(fixture.pump_until([&] { return fixture.succeeded() == 1 && fixture.agree(1); }),
                     "a lone replica committed {} proposals", fixture.succeeded()))
        return;
    fixture.kill(0);
    if (!fixture.restart(0)) return;
    fixture.pump();
    expect_true(fixture.leaders() == 1, "a restarted lone replica did not lead on its first round");
    if (!expect_true(fixture.pump_until([&] { return fixture.agree(1); }), "a lone replica lost its log")) return;
    expect_true(fixture.propose(0, "again", 1) == ucall_status_deferred_k, "propose after the restart refused");
    expect_true(fixture.pump_until([&] { return fixture.succeeded() == 2 && fixture.agree(2); }),
                "a restarted lone replica committed {} proposals", fixture.succeeded());
    group_of(fixture, 0).log.close();
    expect_true(fixture.propose(0, "unsynced", 2) == ucall_status_deferred_k,
                "propose before the failing sync refused");
    ucall_outcome_t& unsynced = fixture.proposals.back().outcome;
    fixture.pump_until([&] { return ucall_outcome_status(&unsynced) != ucall_status_deferred_k; });
    expect_true(ucall_outcome_status(&unsynced) == ucall_status_io_k && fixture.agree(2),
                "an entry that failed to sync ended with {} among {} taken",
                ucall_status_name(ucall_outcome_status(&unsynced)), fixture.replicas[0].committed.size());
}

/** A group of two needs both replicas, each its majority's half: one leads, and proposals through
 *  either commit in one order on both. */
static void test_raft_group_of_two(sweep_cell_t const& cell) {
    group_fixture_t fixture {cell, &ucall_server_init, "two", ucall_security_none_k, 2};
    if (!fixture.start()) return;
    expect_true(fixture.propose(0, "first", 0) == ucall_status_deferred_k, "propose refused");
    expect_true(fixture.propose(1, "second", 1) == ucall_status_deferred_k, "propose refused");
    expect_true(fixture.pump_until([&] { return fixture.succeeded() == 2 && fixture.agree(2); }),
                "a pair committed {} proposals", fixture.succeeded());
    expect_true(fixture.leaders() == 1, "a pair led {} times", fixture.leaders());
}

/** A secured replica restarted twice in quick succession draws a new key epoch each time, which its
 *  probes carry to the others, rekeying both pairs, so it keeps taking and proposing commands. */
static void test_raft_group_rejoins_after_quick_restarts(sweep_cell_t const& cell) {
    group_fixture_t fixture {cell, &ucall_server_init, "secured-restarts", ucall_security_noise_kk_k};
    if (!fixture.start()) return;
    expect_true(fixture.propose(1, "before", 0) == ucall_status_deferred_k, "propose refused");
    if (!expect_true(fixture.pump_until([&] { return fixture.agree(1); }), "the group never committed")) return;
    for (std::size_t restart = 0; restart != 2; ++restart) {
        fixture.kill(0);
        if (!fixture.restart(0)) return;
    }
    expect_true(fixture.propose(0, "after", 1) == ucall_status_deferred_k, "propose through the restarted refused");
    expect_true(fixture.pump_until([&] { return fixture.succeeded(0) == 1 && fixture.agree(2); }),
                "the restarted replica committed {} and took {} entries", fixture.succeeded(0),
                fixture.replicas[0].committed.size());
}

/** A secured group of two whose pair shares a fixed agreement, as two replicas' static keys
 *  would. */
static bool open_secured_pair(raft_group_t& group) {
    group.security = ucall_security_noise_kk_k;
    group.consensus.replicas_count = 2;
    for (std::size_t replica = 0; replica != 2; ++replica)
        if (!expect_true(!uc::st::failed(group.links.emplace_back(group.allocator)), "no room for a link"))
            return false;
    for (std::size_t index = 0; index != sizeof(group.links[1].agreement); ++index)
        group.links[1].agreement[index] = std::byte(index);
    return true;
}

/** The next data datagram @p group secures for the other replica, the same each time, and its
 *  sequence. */
static std::vector<std::byte> secure_next(raft_group_t& group, std::uint64_t& sequence) {
    std::vector<std::byte> secured;
    if (!group.consensus.begin_datagram(group.composed, uc::raft::message_kind_t::append_k, 1) ||
        !uc::raft::append_value(group.composed, std::uint64_t {7}))
        return secured;
    sequence = group.links[1].next_sequence++;
    if (raft_group_t::secure(group, group.links[1], uc::raft::message_kind_t::append_k, sequence))
        secured.assign(group.composed.begin(), group.composed.end());
    return secured;
}

/** A pair's key changes with either replica's key epoch, and this replica's sequences count on
 *  through every rekey of its process, so even a key epoch rolled back to an earlier one, as a
 *  replayed probe once could, secures under a recurring key with nonces it never used; a restarted
 *  process draws a fresh key epoch, so its sequences from zero meet keys no datagram used. */
static void test_raft_group_never_repeats_a_nonce() {
    raft_group_t group {{}};
    if (!open_secured_pair(group)) return;
    group.key_epoch = 1;
    // Each secured datagram's key, named by the other's key epoch, beside its nonce's sequence.
    std::vector<std::array<std::uint64_t, 2>> keys_and_nonces;
    std::vector<std::byte> first {};
    for (std::uint64_t const replica_key_epoch : {std::uint64_t {2}, std::uint64_t {3}, std::uint64_t {2}}) {
        group.links[1].replica_key_epoch = replica_key_epoch;
        raft_group_t::rekey(group, 1);
        for (std::size_t count = 0; count != 3; ++count) {
            std::uint64_t sequence = 0;
            std::vector<std::byte> const secured = secure_next(group, sequence);
            if (!expect_true(!secured.empty(), "nothing was secured")) return;
            if (first.empty()) first = secured;
            else expect_true(secured != first, "a later datagram secured as the first did");
            keys_and_nonces.push_back({replica_key_epoch, sequence});
        }
    }
    std::sort(keys_and_nonces.begin(), keys_and_nonces.end());
    expect_true(std::adjacent_find(keys_and_nonces.begin(), keys_and_nonces.end()) == keys_and_nonces.end(),
                "a key met the same nonce twice");
    raft_group_t restarted {{}};
    if (!open_secured_pair(restarted)) return;
    restarted.key_epoch = 4;
    restarted.links[1].replica_key_epoch = 2;
    raft_group_t::rekey(restarted, 1);
    std::uint64_t sequence = 0;
    std::vector<std::byte> const after_restart = secure_next(restarted, sequence);
    expect_true(sequence == 0 && after_restart != first, "a restart secured its first datagram as an earlier key did");
}

/** A pair moves to a replica's key epoch only on a probe echoing this replica's latest challenge,
 *  so replays of its earlier probes, echoing an older challenge or none, never move it. */
static void test_raft_group_ignores_replayed_probes() {
    raft_group_t group {{}};
    if (!open_secured_pair(group)) return;
    group.key_epoch = 1;
    group.links[1].challenge = 5;
    expect_true(raft_group_t::take_key_epoch(group, 1, 2, 5) && group.links[1].replica_key_epoch == 2,
                "a fresh probe was refused");
    // The replica restarts at key epoch 3, which its probe echoing a newer challenge names.
    group.links[1].challenge = 9;
    expect_true(raft_group_t::take_key_epoch(group, 1, 3, 9) && group.links[1].replica_key_epoch == 3,
                "the restarted replica's fresh probe was refused");
    expect_true(!raft_group_t::take_key_epoch(group, 1, 2, 5) && !raft_group_t::take_key_epoch(group, 1, 2, 0) &&
                    group.links[1].replica_key_epoch == 3,
                "a replayed probe moved the pair back to key epoch {}", group.links[1].replica_key_epoch);
}

/** The group of @ref test_raft_group_commits_in_one_order with every datagram secured under the
 *  pairwise keys of Noise KK's static agreement. */
static void test_raft_group_commits_secured(sweep_cell_t const& cell) {
    commit_in_one_order(cell, &ucall_server_init, "secured-order", ucall_security_noise_kk_k);
}

/** The group of @ref test_raft_group_survives_killed_replicas, secured, so a restarted replica's
 *  fresh sequences pass the other replicas' replay windows. */
static void test_raft_group_survives_secured(sweep_cell_t const& cell) {
    survive_killed_replicas(cell, &ucall_server_init, "secured-killed", ucall_security_noise_kk_k);
}

/** A replica opened with another replica list is refused by the group, so it commits nothing while
 *  the group commits on, and a replica restarted on its directory with another list is refused. */
static void test_raft_group_refuses_other_replica_lists(sweep_cell_t const& cell) {
    group_fixture_t fixture {cell, &ucall_server_init, "foreign"};
    if (!fixture.start()) return;
    expect_true(fixture.propose(0, "before", 0) == ucall_status_deferred_k, "propose refused");
    if (!expect_true(fixture.pump_until([&] { return fixture.agree(1); }), "the group never committed")) return;
    // The third replica leaves and comes back with the first two in another order.
    fixture.kill(2);
    if (!fixture.start_server(2)) return;
    std::array<ucall_bytes_view_t, group_replicas_k> const reordered {fixture.addresses[1], fixture.addresses[0],
                                                                      fixture.addresses[2]};
    expect_true(fixture.open_group(2, reordered) == ucall_status_malformed_k,
                "a log of another replica list was replayed");
    std::filesystem::remove_all(fixture.replicas[2].directory);
    std::filesystem::create_directories(fixture.replicas[2].directory);
    if (!expect_true(fixture.open_group(2, reordered) == ucall_status_success_k, "the foreign replica was refused"))
        return;
    expect_true(fixture.propose(2, "foreign", 1) == ucall_status_deferred_k, "foreign propose refused");
    expect_true(fixture.propose(1, "after", 2) == ucall_status_deferred_k, "propose refused");
    expect_true(fixture.pump_until([&] { return fixture.replicas[0].committed.size() == 2; }),
                "the group stopped committing");
    for (std::size_t round = 0; round != 32; ++round) fixture.pump();
    expect_true(fixture.replicas[2].committed.empty() && !fixture.succeeded(2),
                "the foreign replica committed {} entries", fixture.replicas[2].committed.size());
}

/** One log sync far slower than the rest, as a disk busy with other work has. */
inline constexpr std::uint64_t slow_sync_ns_k = 1'000'000'000;

/** The longest a failover of @p campaigns takes on the estimates of @p fixture's live replicas, in
 *  nanoseconds: each campaign waits up to two election timeouts, of ten round trips and the syncs
 *  of two broadcasts, then spends a pre-vote's round trip and a vote's broadcast; the new leader's
 *  first entry, the forwarded proposal and its commit take a broadcast each. */
static std::uint64_t failover_bound(group_fixture_t& fixture, std::uint64_t campaigns) {
    std::uint64_t round_trip = 0, broadcast = 0;
    for (std::size_t index = 0; index != group_replicas_k; ++index) {
        if (!fixture.replicas[index].group) continue;
        round_trip = fu::max_of(round_trip, group_of(fixture, index).consensus.round_trip_bound());
        broadcast = fu::max_of(broadcast, group_of(fixture, index).consensus.broadcast_time());
    }
    std::uint64_t const timeout = (uc::raft::round_trips_per_election_k - 2) * round_trip + 2 * broadcast;
    return campaigns * (2 * timeout + round_trip + broadcast) + 3 * broadcast;
}

/** Each replica in turn is killed, the leader among them, right after the leader timed one sync of
 *  @ref slow_sync_ns_k, and a survivor commits within @ref failover_bound of the campaigns the term
 *  counted: a slow sync delays an election by its own length a few times over, never tenfold. The
 *  host's load is reported beside each failure. */
static void test_raft_group_fails_over_within_round_trips(sweep_cell_t const& cell) {
    group_fixture_t fixture {cell, &serial_server_init, "failover"};
    if (!fixture.start()) return;
    // The first commit waits for the first election.
    if (!expect_true(fixture.time_commit(0) >= 0, "the group never committed")) return;
    for (std::size_t killed = 0; killed != group_replicas_k; ++killed) {
        // A sync stalling every replica past the timeout ends a term, so await the next leader.
        if (!expect_true(fixture.pump_until([&] { return fixture.leaders() == 1; }), "no leader before killing {}",
                         killed))
            return;
        std::size_t leader = 0;
        while (group_of(fixture, leader).consensus.role != uc::raft::role_t::leader_k) ++leader;
        group_of(fixture, leader).consensus.sample_sync(slow_sync_ns_k);
        // The next append advertises the timeout that sync stretched.
        if (!expect_true(fixture.time_commit(leader) >= 0, "the slowed leader never committed")) return;
        std::size_t const survivor = (killed + 1) % group_replicas_k;
        std::uint64_t const term = group_of(fixture, survivor).consensus.term;
        std::uint64_t const expected = failover_bound(fixture, 1);
        auto const started = steady_clock::now();
        fixture.kill(killed);
        if (!expect_true(fixture.time_commit(survivor) >= 0, "no commit after killing {}", killed)) return;
        auto const failover = std::chrono::duration_cast<std::chrono::nanoseconds>(steady_clock::now() - started);
        std::uint64_t const campaigns = fu::max_of<std::uint64_t>(1, group_of(fixture, survivor).consensus.term - term);
        // A sync slowed meanwhile stretches the estimates after it, so the longer bound holds.
        std::uint64_t const bound = fu::max_of(campaigns * expected, failover_bound(fixture, campaigns));
        double load[1] {};
        [[maybe_unused]] int const sampled = ::getloadavg(load, 1);
        expect_true(static_cast<std::uint64_t>(failover.count()) <= bound,
                    "killing {} took {} ns over {} campaigns, past {} ns, at a load of {:.2f}", killed,
                    failover.count(), campaigns, bound, load[0]);
        if (!fixture.restart(killed)) return;
        if (!expect_true(fixture.pump_until([&] { return fixture.agree(fixture.proposals.size()); }),
                         "replica {} did not catch up", killed))
            return;
    }
}

#if UCALL_WITH_POSIX

/** The group of @ref test_raft_group_commits_in_one_order over queues that delay some transfers a
 *  poll and reset others, so requests reorder across replicas and some never arrive. */
static void test_raft_group_commits_through_faults(sweep_cell_t const& cell) {
    commit_in_one_order(cell, &faulting_server_init, "faults-order");
}

/** The group of @ref test_raft_group_survives_killed_replicas over the same faulting queues. */
static void test_raft_group_survives_through_faults(sweep_cell_t const& cell) {
    survive_killed_replicas(cell, &faulting_server_init, "faults-killed");
}
#endif

#pragma region Consensus

/** The engine alone, over the serial kits and the default allocator, as every network hosts it. */
using consensus_t =
    uc::raft::consensus<uc::http::route_search_t, uc::st::default_allocator<std::byte>, uc::st::serial_row_kit_t>;
using message_t = consensus_t::vector<std::byte>;

/** Two replicas of a group of three, a leader and a follower, passing messages by hand. */
struct consensus_pair_t {
    std::array<ucall_bytes_view_t, group_replicas_k> replicas {bytes_view("a:1"), bytes_view("b:2"), bytes_view("c:3")};
    consensus_t leader {}, follower {};
    message_t message {}, reply {};
    std::uint64_t now = 1;

    /** Opens both, the leader sending one entry per append, so a resent one names an old commit. */
    bool open(std::uint32_t follower_index) {
        std::uint64_t const digest = consensus_t::digest_of(replicas);
        std::size_t kept = 0;
        for (std::uint32_t index : {std::uint32_t {0}, follower_index}) {
            consensus_t& replica = index ? follower : leader;
            if (replica.open(static_cast<std::uint32_t>(group_replicas_k), index, digest, initial_round_trip_k, 1,
                             index + 1) != ucall_status_success_k ||
                replica.replay({}, kept) != ucall_status_success_k)
                return false;
            replica.unsaved.clear();
            replica.start(now);
        }
        return true;
    }

    /** Elects the leader with the follower's vote. */
    bool elect() {
        ucall_status_t status = ucall_status_success_k;
        bool const voted = leader.stand(now) == ucall_status_success_k &&
                           leader.compose_vote_request(follower.self, now, message) &&
                           follower.answer_vote(message, now, reply, status) == uc::raft::verdict_t::answered_k &&
                           leader.take_vote(reply, now) == ucall_status_success_k;
        leader.count_synced();
        return voted && leader.role == uc::raft::role_t::leader_k;
    }

    /** Proposes @p count commands. */
    bool propose(std::size_t count) {
        for (std::size_t number = 1; number <= count; ++number) {
            uc::raft::proposal_id_t id {};
            std::memcpy(id.data(), &number, sizeof(number));
            std::uint64_t generation = 0;
            if (leader.propose(id, std::as_bytes(std::span {"command", 7}), generation) != ucall_status_success_k)
                return false;
        }
        leader.count_synced();
        return true;
    }

    /** Composes the leader's next append for the follower into @p output. */
    bool compose(message_t& output) { return leader.compose_append(follower.self, ++now, output); }

    /** Hands @p input to the follower and its answer back to the leader. */
    uc::raft::verdict_t deliver(message_t const& input) {
        ucall_status_t status = ucall_status_success_k;
        uc::raft::verdict_t const verdict = follower.answer_append(input, now, reply, status);
        if (verdict == uc::raft::verdict_t::answered_k) [[maybe_unused]]
            ucall_status_t const taken = leader.take_append(reply, now);
        return verdict;
    }
};

/** A follower that learned a commit past an entry never lowers it when an older append naming that
 *  entry arrives again, and an append with bytes past its last entry changes nothing at all. */
static void test_raft_consensus_takes_stale_and_malformed_appends() {
    consensus_pair_t majority, lagging;
    if (!expect_true(majority.open(1) && majority.elect() && majority.propose(3), "the first follower")) return;
    // The first follower carries the commit to the log's end.
    for (std::size_t round = 0; round != 16 && majority.leader.commit != majority.leader.last_generation(); ++round)
        if (majority.compose(majority.message)) [[maybe_unused]]
            uc::raft::verdict_t const delivered = majority.deliver(majority.message);
    if (!expect_true(majority.leader.commit == 4, "the leader committed {}", majority.leader.commit)) return;
    // The second follower hears the same leader, one entry per append under a commit of four.
    consensus_t& second = lagging.follower;
    if (!expect_true(lagging.open(2), "the second follower")) return;
    message_t first {}, next {};
    if (!expect_true(majority.leader.compose_append(2, ++majority.now, first), "no first append")) return;
    ucall_status_t status = ucall_status_success_k;
    expect_true(second.answer_append(first, majority.now, majority.reply, status) == uc::raft::verdict_t::answered_k);
    expect_true(majority.leader.take_append(majority.reply, majority.now) == ucall_status_success_k);
    if (!expect_true(majority.leader.compose_append(2, ++majority.now, next), "no second append")) return;
    expect_true(second.answer_append(next, majority.now, majority.reply, status) == uc::raft::verdict_t::answered_k);
    expect_true(second.commit == 2, "the second follower committed {}", second.commit);
    expect_true(second.answer_append(first, majority.now, majority.reply, status) == uc::raft::verdict_t::answered_k,
                "the repeated append was refused");
    expect_true(second.commit == 2, "the repeated append lowered the commit to {}", second.commit);
    // The third entry with one stray byte after it stores nothing and moves no term.
    expect_true(majority.leader.take_append(majority.reply, majority.now) == ucall_status_success_k);
    message_t third {};
    if (!expect_true(majority.leader.compose_append(2, ++majority.now, third), "no third append")) return;
    [[maybe_unused]] uc::st::status_t const stray = third.push_back(std::byte {0});
    second.unsaved.clear();
    std::uint64_t const last = second.last_generation(), term = second.term;
    expect_true(second.answer_append(third, majority.now, majority.reply, status) == uc::raft::verdict_t::malformed_k,
                "the malformed append was answered");
    expect_true(second.last_generation() == last && second.term == term && second.unsaved.empty(),
                "the malformed append changed the log to {} entries", second.last_generation());
}

/** A leader's election keeps the round trips it measured to each replica, as the replicas and their
 *  links outlive the term, while the election timeout it advertises lasts only while it leads: its
 *  follower draws its wait from that, and from its own estimate once a later term begins. It also
 *  refuses pre-votes while its majority answers, and grants them once it stepped down. */
static void test_raft_consensus_keeps_round_trips_across_terms() {
    consensus_pair_t pair;
    if (!expect_true(pair.open(1), "the pair")) return;
    pair.leader.sample_round_trip(1, 2'000, pair.now);
    pair.leader.sample_round_trip(2, 3'000, pair.now);
    if (!expect_true(pair.elect(), "no election")) return;
    expect_true(
        pair.leader.replicas[1].smoothed_round_trip == 2'000 && pair.leader.replicas[2].smoothed_round_trip == 3'000,
        "the election reset the round trips to {} and {} ns", pair.leader.replicas[1].smoothed_round_trip,
        pair.leader.replicas[2].smoothed_round_trip);
    pair.leader.sample_sync(slow_sync_ns_k);
    std::uint64_t const own = pair.follower.election_timeout(), advertised = pair.leader.election_timeout();
    if (!expect_true(own != advertised && pair.compose(pair.message), "no append")) return;
    expect_true(pair.deliver(pair.message) == uc::raft::verdict_t::answered_k, "the append was refused");
    std::uint64_t const wait = pair.follower.election_due - pair.now;
    expect_true(pair.follower.election_timeout() == advertised && wait >= advertised && wait < 2 * advertised,
                "the follower waits {} ns under an advertised {} ns", wait, advertised);
    // A timeout later the follower answers once more, then campaigns as if it missed a heartbeat.
    pair.now += advertised;
    if (!expect_true(pair.compose(pair.message), "no heartbeat")) return;
    expect_true(pair.deliver(pair.message) == uc::raft::verdict_t::answered_k, "the heartbeat was refused");
    ucall_status_t status = ucall_status_success_k;
    std::uint64_t due = 0;
    expect_true(pair.follower.campaign(pair.now) == ucall_status_success_k &&
                pair.follower.compose_vote_request(0, pair.now, pair.message));
    expect_true(
        pair.leader.answer_vote(pair.message, pair.now, pair.reply, status) == uc::raft::verdict_t::answered_k &&
            pair.follower.take_vote(pair.reply, pair.now) == ucall_status_success_k &&
            pair.follower.role == uc::raft::role_t::pre_candidate_k,
        "a leader its majority hears granted a pre-vote");
    pair.now += 2 * advertised;
    expect_true(
        pair.leader.tick(pair.now, due) == ucall_status_success_k && pair.leader.role == uc::raft::role_t::follower_k,
        "a leader its majority left kept leading");
    expect_true(
        pair.leader.answer_vote(pair.message, pair.now, pair.reply, status) == uc::raft::verdict_t::answered_k &&
            pair.follower.take_vote(pair.reply, pair.now) == ucall_status_success_k &&
            pair.follower.role == uc::raft::role_t::candidate_k,
        "a leader that stepped down refused a pre-vote");
    expect_true(pair.follower.follow_term(pair.follower.term + 1, pair.now) == ucall_status_success_k);
    expect_true(pair.follower.election_timeout() == own, "a later term kept the timeout of the last at {} ns",
                pair.follower.election_timeout());
}

#pragma endregion Consensus

#pragma region Simulation

/** One-way delay of a simulated datagram, the unit every simulated time is drawn in. */
inline constexpr std::uint64_t simulated_delay_ns_k = 1'000'000;

/** Delays one simulated run covers: probes measure two-delay round trips, so the broadcast time
 *  is six delays and an election timeout sixty, and a run spans some sixteen of them. */
inline constexpr std::uint64_t simulated_run_delays_k = 1'000;

/** Most bytes a simulated datagram holds, so a lagging replica's entries span several appends. */
inline constexpr std::size_t simulated_datagram_bytes_k = 256;

/** One in this many simulated datagrams is lost, one in as many again is sent twice. */
inline constexpr std::uint64_t simulated_loss_k = 10;

/** One in this many simulated datagrams is held up to a hundred delays, past an election timeout,
 *  so it arrives behind later datagrams and terms. */
inline constexpr std::uint64_t simulated_hold_k = 20;

/** A replica of a simulated group: its engine while it runs, the bytes its log made durable, and
 *  the latest vote it promised by sending, which its replay must keep. */
struct simulated_replica_t {
    std::optional<consensus_t> engine {};
    std::vector<std::byte> log {};
    std::uint64_t wake = 0, restart = 0, next_sequence = 0, commit = 0;
    std::vector<std::uint64_t> request_sequences {}, requests_sent {};
    std::uint64_t promised_term = 0;
    std::uint32_t promised_vote = uc::raft::no_replica_k;
    bool tears_next_write = false;
};

/** A datagram in flight to @c receiver, arriving at @c arrival. */
struct simulated_datagram_t {
    std::uint64_t arrival = 0;
    std::uint32_t receiver = 0;
    std::vector<std::byte> bytes {};
};

/**
 *  @brief Engines of one group over a virtual clock and a network that loses, duplicates and holds
 *      datagrams, reordering them, with replicas crashing, some mid-write, and Raft's safety
 *      checked after every step.
 *
 *  The host's part is played as @c raft_group plays it: records land before anything a step
 *  composed leaves, answers time the round trip of the request they echo, and a restarted replica
 *  replays its log, truncated where a torn write left it, and measures the others as probes do.
 */
struct simulated_group_t {
    split_mix_generator_t generator;
    std::vector<simulated_replica_t> replicas;
    std::vector<simulated_datagram_t> network {};
    message_t composed {};
    std::uint64_t now = 0, digest = 0, next_proposal = 0, next_crash = 0, proposals = 0;

    /** The replica that led each term, or none. */
    std::vector<std::uint32_t> leaders {};

    /** The term and proposal ID committed at each generation, the first at index zero. */
    std::vector<std::pair<std::uint64_t, uc::raft::proposal_id_t>> committed {};

    std::string failure {};

    simulated_group_t(std::uint64_t key, std::uint32_t size) : generator(key), replicas(size) {
        digest = generator();
        for (std::uint32_t replica = 0; replica != size; ++replica) restart(replica);
    }

    std::uint64_t delays(std::uint64_t count) { return generator.below(count * simulated_delay_ns_k + 1); }
    bool running(std::uint32_t replica) const { return replicas[replica].engine.has_value(); }
    void fail(std::string text) {
        if (failure.empty()) failure = std::move(text);
    }

    /** Starts @p replica from its log: replays it, keeps what replayed whole, and measures every
     *  other replica as its first probes would. */
    void restart(std::uint32_t replica) {
        simulated_replica_t& simulated = replicas[replica];
        consensus_t& engine = simulated.engine.emplace();
        auto const size = static_cast<std::uint32_t>(replicas.size());
        std::size_t kept = 0;
        if (engine.open(size, replica, digest, 20 * simulated_delay_ns_k, simulated_datagram_bytes_k, generator()) !=
                ucall_status_success_k ||
            engine.replay(simulated.log, kept) != ucall_status_success_k)
            return fail(fmt::format("replica {} could not replay its {}-byte log", replica, simulated.log.size()));
        simulated.log.resize(kept);
        if (engine.term < simulated.promised_term ||
            (engine.term == simulated.promised_term && engine.voted_for != simulated.promised_vote))
            return fail(fmt::format("replica {} replayed term {} and vote {} after promising {} in term {}", replica,
                                    engine.term, engine.voted_for, simulated.promised_vote, simulated.promised_term));
        simulated.tears_next_write = false;
        if (!save(replica)) return;
        engine.start(now);
        for (std::uint32_t other = 0; other != size; ++other)
            if (other != replica) engine.sample_round_trip(other, 2 * simulated_delay_ns_k, now);
        simulated.request_sequences.assign(size, 0);
        simulated.requests_sent.assign(size, 0);
        simulated.commit = engine.commit;
        simulated.wake = now;
        check(replica);
    }

    /** Stops @p replica, which comes back within two election timeouts. */
    void crash(std::uint32_t replica) {
        replicas[replica].engine.reset();
        replicas[replica].restart = now + delays(120);
    }

    /** Makes @p replica's unsaved records durable, unless a tear is due: then a prefix lands, at
     *  times followed by bytes no record wrote, and the replica crashes before anything leaves. */
    bool save(std::uint32_t replica) {
        simulated_replica_t& simulated = replicas[replica];
        message_t& unsaved = simulated.engine->unsaved;
        std::size_t landed = unsaved.size();
        if (simulated.tears_next_write && landed) landed = generator.below(landed);
        simulated.log.insert(simulated.log.end(), unsaved.data(), unsaved.data() + landed);
        if (landed == unsaved.size()) {
            if (landed) simulated.engine->count_synced();
            unsaved.clear();
            return true;
        }
        for (std::uint64_t garbage = generator.below(2) * (1 + generator.below(16)); garbage; --garbage)
            simulated.log.push_back(static_cast<std::byte>(generator()));
        crash(replica);
        return false;
    }

    /** Notes that @p replica promised its vote in @p term to @p vote, by sending it. */
    void promise(std::uint32_t replica, std::uint64_t term, std::uint32_t vote) {
        simulated_replica_t& simulated = replicas[replica];
        if (term < simulated.promised_term || (term == simulated.promised_term && vote != simulated.promised_vote))
            return fail(fmt::format("replica {} promised {} in term {} after {} in term {}", replica, vote, term,
                                    simulated.promised_vote, simulated.promised_term));
        simulated.promised_term = term;
        simulated.promised_vote = vote;
    }

    /** Sends what @p replica composed to @p receiver: stamps its sequence, keeps a request's for
     *  the answer's echo, notes the vote it promises, then loses, duplicates or holds it. */
    void send(std::uint32_t replica, std::uint32_t receiver) {
        using kind_t = uc::raft::message_kind_t;
        simulated_replica_t& simulated = replicas[replica];
        uc::raft::datagram_header_t header;
        std::memcpy(&header, composed.data(), sizeof(header));
        header.sequence = simulated.next_sequence++;
        std::memcpy(composed.data(), &header, sizeof(header));
        if (header.kind == kind_t::pre_vote_k || header.kind == kind_t::vote_k || header.kind == kind_t::append_k) {
            simulated.request_sequences[receiver] = header.sequence;
            simulated.requests_sent[receiver] = now;
        }
        // A vote request carries the candidate's own vote, and a granting answer its sender's.
        if (header.kind == kind_t::vote_k) promise(replica, header.term, replica);
        uc::raft::vote_t granted = uc::raft::vote_t::unasked_k;
        if (header.kind == kind_t::vote_answer_k)
            std::memcpy(&granted, composed.data() + sizeof(header) + sizeof(std::uint64_t), sizeof(granted));
        if (granted == uc::raft::vote_t::granted_k) promise(replica, header.term, receiver);
        if (generator.below(simulated_loss_k) == 0) return;
        for (std::size_t copies = generator.below(2 * simulated_loss_k) ? 1 : 2; copies; --copies) {
            std::uint64_t delay = simulated_delay_ns_k / 2 + delays(1);
            if (generator.below(simulated_hold_k) == 0) delay += delays(100);
            network.push_back({now + delay, receiver, {composed.data(), composed.data() + composed.size()}});
        }
    }

    /** Hands @p datagram to its receiver, if running, as @c raft_group::take_datagram does. */
    void deliver(simulated_datagram_t const& datagram) {
        using kind_t = uc::raft::message_kind_t;
        std::uint32_t const replica = datagram.receiver;
        if (!running(replica)) return;
        simulated_replica_t& simulated = replicas[replica];
        consensus_t& engine = *simulated.engine;
        uc::raft::datagram_header_t header;
        std::memcpy(&header, datagram.bytes.data(), sizeof(header));
        std::span<std::byte const> const bytes {datagram.bytes};
        ucall_status_t status = ucall_status_success_k;
        uc::raft::verdict_t verdict = uc::raft::verdict_t::malformed_k;
        switch (header.kind) {
        case kind_t::pre_vote_k:
        case kind_t::vote_k: verdict = engine.answer_vote(bytes, now, composed, status); break;
        case kind_t::append_k: verdict = engine.answer_append(bytes, now, composed, status); break;
        case kind_t::pre_vote_answer_k:
        case kind_t::vote_answer_k: status = engine.take_vote(bytes, now); break;
        case kind_t::append_answer_k: status = engine.take_append(bytes, now); break;
        default:
            return fail(fmt::format("replica {} received kind {}", replica, static_cast<std::uint32_t>(header.kind)));
        }
        if (status != ucall_status_success_k)
            return fail(fmt::format("replica {} took kind {} with {}", replica, static_cast<std::uint32_t>(header.kind),
                                    ucall_status_name(status)));
        if (header.kind == kind_t::pre_vote_answer_k || header.kind == kind_t::vote_answer_k ||
            header.kind == kind_t::append_answer_k) {
            std::uint64_t echoed;
            std::memcpy(&echoed, datagram.bytes.data() + sizeof(header), sizeof(echoed));
            if (echoed == simulated.request_sequences[header.sender] && simulated.requests_sent[header.sender]) {
                engine.sample_round_trip(header.sender, now - simulated.requests_sent[header.sender], now);
                simulated.requests_sent[header.sender] = 0;
            }
        }
        if (!save(replica)) return;
        check(replica);
        if (verdict == uc::raft::verdict_t::answered_k) send(replica, header.sender);
        simulated.wake = now;
    }

    /** Runs @p replica's clock and sends what its role sends, as @c raft_group::progress does. */
    void progress(std::uint32_t replica) {
        simulated_replica_t& simulated = replicas[replica];
        consensus_t& engine = *simulated.engine;
        std::uint64_t due = 0;
        if (ucall_status_t const ticked = engine.tick(now, due); ticked != ucall_status_success_k)
            return fail(fmt::format("replica {} ticked with {}", replica, ucall_status_name(ticked)));
        if (!save(replica)) return;
        check(replica);
        for (std::uint32_t other = 0; other != replicas.size(); ++other)
            if (other != replica &&
                (engine.role == uc::raft::role_t::leader_k ? engine.compose_append(other, now, composed)
                                                           : engine.compose_vote_request(other, now, composed)))
                send(replica, other);
        simulated.wake = due;
    }

    /** Proposes the next command, or retries an earlier one, at a leader drawn from those running,
     *  as a proposal forwarded to whichever replica leads would be. */
    void propose() {
        std::vector<std::uint32_t> leading;
        for (std::uint32_t replica = 0; replica != replicas.size(); ++replica)
            if (running(replica) && replicas[replica].engine->role == uc::raft::role_t::leader_k)
                leading.push_back(replica);
        if (leading.empty()) return;
        std::uint32_t const replica = leading[generator.below(leading.size())];
        std::uint64_t const number = proposals && generator.below(4) == 0 ? 1 + generator.below(proposals)
                                                                          : ++proposals;
        uc::raft::proposal_id_t id {};
        std::memcpy(id.data(), &number, sizeof(number));
        std::byte command[24];
        std::size_t const length = number % (sizeof(command) + 1);
        std::fill(command, command + length, static_cast<std::byte>(number));
        std::uint64_t generation = 0;
        if (ucall_status_t const proposed = replicas[replica].engine->propose(id, {command, length}, generation);
            proposed != ucall_status_success_k)
            return fail(
                fmt::format("replica {} proposed command {} with {}", replica, number, ucall_status_name(proposed)));
        if (!save(replica)) return;
        check(replica);
        replicas[replica].wake = now;
    }

    /** Checks Raft's safety after a step of @p replica: one leader per term, holding every entry
     *  committed before it led; a commit that never lowers nor passes the log; one entry committed
     *  at each generation; and two logs holding an entry of one term at one generation holding the
     *  same entries up to it. */
    void check(std::uint32_t replica) {
        simulated_replica_t& simulated = replicas[replica];
        consensus_t const& engine = *simulated.engine;
        if (engine.commit < simulated.commit || engine.commit > engine.last_generation())
            return fail(fmt::format("replica {} moved its commit from {} to {} over {} entries", replica,
                                    simulated.commit, engine.commit, engine.last_generation()));
        for (std::uint64_t generation = simulated.commit + 1; generation <= engine.commit; ++generation) {
            std::pair<std::uint64_t, uc::raft::proposal_id_t> const entry {engine.term_at(generation),
                                                                           engine.proposal_id_at(generation)};
            if (generation > committed.size()) committed.push_back(entry);
            else if (committed[generation - 1] != entry)
                return fail(fmt::format("replica {} committed another entry at {}", replica, generation));
        }
        simulated.commit = engine.commit;
        if (engine.role == uc::raft::role_t::leader_k) {
            if (leaders.size() <= engine.term) leaders.resize(engine.term + 1, uc::raft::no_replica_k);
            std::uint32_t& leader = leaders[engine.term];
            if (leader != uc::raft::no_replica_k && leader != replica)
                return fail(fmt::format("replicas {} and {} both led term {}", leader, replica, engine.term));
            if (leader == uc::raft::no_replica_k) {
                leader = replica;
                for (std::uint64_t generation = 1; generation <= committed.size(); ++generation)
                    if (generation > engine.last_generation() ||
                        engine.term_at(generation) != committed[generation - 1].first ||
                        engine.proposal_id_at(generation) != committed[generation - 1].second)
                        return fail(fmt::format("replica {} led term {} without the entry committed at {}", replica,
                                                engine.term, generation));
            }
        }
        for (std::uint32_t other = 0; other != replicas.size(); ++other) {
            if (other == replica || !running(other)) continue;
            consensus_t const& theirs_engine = *replicas[other].engine;
            std::uint64_t generation = fu::min_of(engine.last_generation(), theirs_engine.last_generation());
            while (generation && engine.term_at(generation) != theirs_engine.term_at(generation)) --generation;
            for (; generation; --generation) {
                auto const own = engine.command_at(generation), theirs = theirs_engine.command_at(generation);
                if (engine.term_at(generation) != theirs_engine.term_at(generation) ||
                    engine.proposal_id_at(generation) != theirs_engine.proposal_id_at(generation) ||
                    !std::equal(own.begin(), own.end(), theirs.begin(), theirs.end()))
                    return fail(fmt::format("replicas {} and {} differ at {} below an entry they share", replica, other,
                                            generation));
            }
        }
    }

    /** Steps the earliest event until @p until: a datagram arriving, a replica's clock, a restart,
     *  a proposal, or a fault crashing a replica now or at its next write. */
    void run(std::uint64_t until) {
        next_proposal = delays(40);
        next_crash = delays(150);
        // Each step moves the clock or a replica's due past it, so a run takes far fewer steps.
        std::size_t const step_limit = until / simulated_delay_ns_k * 1'000;
        for (std::size_t step = 0; failure.empty(); ++step) {
            if (step == step_limit) return fail("the simulation spun in place");
            enum class event_t { arrival, wake, restart, proposal, crash } event = event_t::crash;
            std::uint64_t next = next_crash;
            std::size_t chosen = 0;
            for (std::size_t index = 0; index != network.size(); ++index) {
                if (network[index].arrival >= next) continue;
                next = network[index].arrival;
                chosen = index;
                event = event_t::arrival;
            }
            for (std::uint32_t replica = 0; replica != replicas.size(); ++replica) {
                std::uint64_t const due = running(replica) ? replicas[replica].wake : replicas[replica].restart;
                if (due >= next) continue;
                next = due;
                chosen = replica;
                event = running(replica) ? event_t::wake : event_t::restart;
            }
            if (next_proposal < next) {
                next = next_proposal;
                event = event_t::proposal;
            }
            if (next >= until) return;
            now = fu::max_of(now, next);
            switch (event) {
            case event_t::arrival: {
                simulated_datagram_t const datagram = std::move(network[chosen]);
                network[chosen] = std::move(network.back());
                network.pop_back();
                deliver(datagram);
                break;
            }
            case event_t::wake: progress(static_cast<std::uint32_t>(chosen)); break;
            case event_t::restart: restart(static_cast<std::uint32_t>(chosen)); break;
            case event_t::proposal:
                propose();
                next_proposal = now + 1 + delays(40);
                break;
            case event_t::crash: {
                auto const replica = static_cast<std::uint32_t>(generator.below(replicas.size()));
                if (running(replica) && generator.below(2)) replicas[replica].tears_next_write = true;
                else if (running(replica)) crash(replica);
                next_crash = now + 1 + delays(150);
                break;
            }
            }
        }
    }
};

/** Groups of @p size engines, each run over its own stream, keep Raft's safety through loss,
 *  duplicates, reordering, delays and crashes with torn writes; the first failing run is named. */
static void simulate_groups(std::uint32_t size) {
    std::size_t const runs = scaled_iterations(200);
    std::size_t committed = 0;
    for (std::size_t run = 0; run != runs; ++run) {
        simulated_group_t group {case_stream_key(run), size};
        group.run(simulated_run_delays_k * simulated_delay_ns_k);
        if (!expect_true(group.failure.empty(), "run {} of {} over stream {:#x}: {}", run, runs, case_stream_key(run),
                         group.failure))
            return;
        committed += group.committed.size();
    }
    expect_true(committed >= runs, "{} runs committed only {} entries", runs, committed);
}
static void test_raft_consensus_stays_safe_among_three() { simulate_groups(3); }
static void test_raft_consensus_stays_safe_among_five() { simulate_groups(5); }

#pragma endregion Simulation

#pragma region Datagrams

/** Whether @p datagram, from replica one of a pair to replica zero under @p digest, holds its
 *  kind's body, spelled apart from the code reading it: the exact length, the entries an append
 *  counts, and a proposal's proposal ID other than all zeros. */
static bool decodes(std::span<std::byte const> datagram, std::uint64_t digest) {
    using kind_t = uc::raft::message_kind_t;
    uc::raft::datagram_header_t header;
    if (datagram.size() < sizeof(header)) return false;
    std::memcpy(&header, datagram.data(), sizeof(header));
    if (header.digest != digest || header.sender != 1) return false;
    std::span<std::byte const> const body = datagram.subspan(sizeof(header));
    std::size_t const word = sizeof(std::uint64_t), id = std::tuple_size_v<uc::raft::proposal_id_t>;
    switch (header.kind) {
    case kind_t::probe_k: return body.size() == 3 * word;
    case kind_t::probe_answer_k: return body.size() == 4 * word;
    case kind_t::pre_vote_k:
    case kind_t::vote_k: return body.size() == 2 * word;
    case kind_t::pre_vote_answer_k:
    case kind_t::vote_answer_k: return body.size() == word + 1;
    case kind_t::append_answer_k: return body.size() == 2 * word + 1;
    case kind_t::propose_answer_k: return body.size() == id + word + 1;
    case kind_t::propose_k:
        return body.size() >= id &&
               std::any_of(body.begin(), body.begin() + id, [](std::byte b) { return b != std::byte {}; });
    case kind_t::append_k: {
        if (body.size() < uc::raft::append_head_bytes_k) return false;
        std::uint32_t count;
        std::memcpy(&count, body.data() + uc::raft::append_head_bytes_k - sizeof(count), sizeof(count));
        std::size_t offset = uc::raft::append_head_bytes_k;
        for (; count; --count) {
            if (body.size() - offset < uc::raft::entry_frame_bytes_k) return false;
            std::uint32_t length;
            std::memcpy(&length, body.data() + offset + word, sizeof(length));
            offset += uc::raft::entry_frame_bytes_k;
            if (body.size() - offset < length) return false;
            offset += length;
        }
        return offset == body.size();
    }
    }
    return false;
}

/** Every field a received datagram may move in @p group, so a dropped one is seen to move none. */
static std::vector<std::uint64_t> state_of(raft_group_t const& group) {
    raft_group_t::consensus_t const& engine = group.consensus;
    std::vector<std::uint64_t> state {engine.term,
                                      engine.voted_for,
                                      engine.leader,
                                      static_cast<std::uint64_t>(engine.role),
                                      engine.commit,
                                      engine.election_due,
                                      engine.heard_leader,
                                      engine.led_since,
                                      engine.advertised_election,
                                      engine.random_state,
                                      engine.last_generation(),
                                      engine.entry_bytes.size(),
                                      engine.unsaved.size(),
                                      group.log.length,
                                      group.proposals.size(),
                                      group.held.size(),
                                      static_cast<std::uint64_t>(group.failure)};
    for (auto const& record : engine.replicas)
        state.insert(state.end(),
                     {record.next_generation, record.matched_generation, record.due, record.smoothed_round_trip,
                      record.round_trip_variation, record.heard, static_cast<std::uint64_t>(record.vote)});
    for (auto const& link : group.links)
        state.insert(state.end(),
                     {link.replica_key_epoch, link.challenge, link.replica_challenge, link.next_sequence,
                      static_cast<std::uint64_t>(link.data_keying), link.request_sequence, link.request_sent,
                      link.probe_due, link.latest_sequence, link.accepted_window, link.queued.size()});
    return state;
}

/** A group of two hosted without a loop, its logs in @p root: each replica's sends queue on its
 *  link as behind a send in flight, and probes wait, as if one just went, so nothing but a
 *  datagram that decodes moves the receiver. */
struct datagram_pair_t {
    std::array<ucall_bytes_view_t, 2> names {bytes_view("a:1"), bytes_view("b:2")};
    raft_group_t receiver {{}}, sender {{}};
    std::uint64_t now = 1'000'000'000;

    ~datagram_pair_t() {
        receiver.log.close();
        sender.log.close();
    }

    bool open(ucall_security_t security, std::filesystem::path const& root) {
        std::uint64_t const digest = raft_group_t::consensus_t::digest_of(names);
        for (std::uint32_t replica = 0; replica != 2; ++replica) {
            raft_group_t& group = replica ? sender : receiver;
            group.security = security;
            group.key_epoch = replica + 1;
            std::size_t kept = 0;
            if (group.consensus.open(2, replica, digest, initial_round_trip_k, 1232, replica + 1) !=
                    ucall_status_success_k ||
                group.consensus.replay({}, kept) != ucall_status_success_k)
                return false;
            for (std::uint32_t link = 0; link != 2; ++link)
                if (uc::st::failed(group.links.emplace_back(group.allocator))) return false;
            raft_group_t::replica_link_t& link = group.links[1 - replica];
            for (std::size_t index = 0; index != sizeof(link.agreement); ++index)
                link.agreement[index] = std::byte(index);
            raft_group_t::crypto_t::aes_init(&link.probe_key, reinterpret_cast<sz_u8_t const*>(link.agreement),
                                             nullptr);
            link.replica_key_epoch = 2 - replica;
            link.send_operation = datagram_operation_t::submitted_k;
            link.probe_due = (std::numeric_limits<std::uint64_t>::max)();
            if (security == ucall_security_noise_kk_k) raft_group_t::rekey(group, 1 - replica);
            std::filesystem::path const directory = root / fmt::format("replica-{}", replica);
            std::filesystem::create_directories(directory);
            raft_group_t::vector<char> path {raft_group_t::rebound_allocator<char> {group.allocator}};
            if (group.log.open(directory.string(), path) != ucall_status_success_k ||
                raft_group_t::save(group) != ucall_status_success_k)
                return false;
            group.consensus.start(now);
        }
        return true;
    }

    /** Takes the datagram @p group queued for the other replica, and the echo an answer carries. */
    static std::vector<std::byte> take_queued(raft_group_t& group) {
        raft_group_t::replica_link_t& link = group.links[1 - group.consensus.self];
        std::uint32_t length = 0;
        if (link.queued.size() < sizeof(length)) return {};
        std::memcpy(&length, link.queued.data(), sizeof(length));
        std::vector<std::byte> datagram(link.queued.data() + sizeof(length),
                                        link.queued.data() + fu::min_of(link.queued.size(), sizeof(length) + length));
        link.queued.clear();
        return datagram;
    }
};

/** One valid datagram of each kind, sent through the sender's own path, with the sequence of the
 *  receiver's request it answers, if any. */
struct datagram_seed_t {
    std::vector<std::byte> bytes {};
    std::uint64_t echo = 0;
};

/** Builds a datagram of every kind the sender sends, answering the receiver's requests. */
static std::vector<datagram_seed_t> seed_datagrams(datagram_pair_t& pair) {
    using kind_t = uc::raft::message_kind_t;
    raft_group_t& sender = pair.sender;
    raft_group_t& receiver = pair.receiver;
    std::vector<datagram_seed_t> seeds;
    ucall_status_t status = ucall_status_success_k;
    // Sends what the sender composed, keeping the echo before KK's encryption hides it.
    auto const send = [&] {
        std::uint64_t echo = 0;
        if (sender.composed.size() >= sizeof(uc::raft::datagram_header_t) + sizeof(echo))
            std::memcpy(&echo, sender.composed.data() + sizeof(uc::raft::datagram_header_t), sizeof(echo));
        raft_group_t::send(sender, 0, pair.now);
        sender.consensus.unsaved.clear();
        seeds.push_back({datagram_pair_t::take_queued(sender), echo});
    };
    raft_group_t::send_probe(sender, 0, pair.now);
    seeds.push_back({datagram_pair_t::take_queued(sender), 0});
    // The receiver's probe, answered by the sender's own receive path.
    raft_group_t::send_probe(receiver, 1, pair.now);
    receiver.links[1].probe_due = (std::numeric_limits<std::uint64_t>::max)();
    std::vector<std::byte> probe = datagram_pair_t::take_queued(receiver);
    raft_group_t::take_datagram(sender, probe, pair.now);
    std::vector<std::byte> answer = datagram_pair_t::take_queued(sender);
    uc::raft::datagram_header_t header {};
    if (answer.size() >= sizeof(header)) std::memcpy(&header, answer.data(), sizeof(header));
    if (!expect_true(header.kind == kind_t::probe_answer_k, "the sender queued kind {} first, not its answer",
                     static_cast<std::uint32_t>(header.kind)))
        return {};
    seeds.push_back({std::move(answer), receiver.links[1].request_sequence});
    // The receiver's pre-vote, vote and append, answered by the sender's engine.
    if (receiver.consensus.campaign(pair.now) != ucall_status_success_k ||
        !receiver.consensus.compose_vote_request(1, pair.now, receiver.composed) ||
        sender.consensus.answer_vote(receiver.composed, pair.now, sender.composed, status) !=
            uc::raft::verdict_t::answered_k)
        return {};
    send();
    if (receiver.consensus.stand(pair.now) != ucall_status_success_k ||
        !receiver.consensus.compose_vote_request(1, pair.now, receiver.composed) ||
        sender.consensus.answer_vote(receiver.composed, pair.now, sender.composed, status) !=
            uc::raft::verdict_t::answered_k)
        return {};
    send();
    if (receiver.consensus.lead(pair.now) != ucall_status_success_k ||
        !receiver.consensus.compose_append(1, pair.now, receiver.composed) ||
        sender.consensus.answer_append(receiver.composed, pair.now, sender.composed, status) !=
            uc::raft::verdict_t::answered_k)
        return {};
    send();
    receiver.consensus.unsaved.clear();
    // The sender's own campaign, leadership with two entries, and a proposal and its answer.
    if (sender.consensus.campaign(pair.now) != ucall_status_success_k ||
        !sender.consensus.compose_vote_request(0, pair.now, sender.composed))
        return {};
    send();
    if (sender.consensus.stand(pair.now) != ucall_status_success_k ||
        !sender.consensus.compose_vote_request(0, pair.now, sender.composed))
        return {};
    send();
    uc::raft::proposal_id_t id {std::byte {1}};
    std::uint64_t generation = 0;
    if (sender.consensus.lead(pair.now) != ucall_status_success_k ||
        sender.consensus.propose(id, std::as_bytes(std::span {"command", 7}), generation) != ucall_status_success_k ||
        !sender.consensus.compose_append(0, pair.now, sender.composed))
        return {};
    send();
    if (!sender.consensus.begin_datagram(sender.composed, kind_t::propose_k, sender.consensus.term) ||
        !uc::raft::append_bytes(sender.composed, id) ||
        !uc::raft::append_bytes(sender.composed, std::as_bytes(std::span {"command", 7})))
        return {};
    send();
    if (!sender.consensus.begin_datagram(sender.composed, kind_t::propose_answer_k, sender.consensus.term) ||
        !uc::raft::append_bytes(sender.composed, id) || !uc::raft::append_value(sender.composed, generation) ||
        !uc::raft::append_value(sender.composed, proposal_verdict_t::committed_k))
        return {};
    send();
    return seeds;
}

/** A secured pair whose first replica probed before the second listened keys both ways once the
 *  second probes: the first answers, so the second keys and probes back, echoing the first
 *  replica's challenge, which keys its side too without waiting for a probe to come due. Requests
 *  then time round trips only where no log sync delays their answers. */
static void test_raft_group_keys_both_sides_by_probing_back() {
    std::filesystem::path const root = std::filesystem::temp_directory_path() /
                                       fmt::format("ucall-raft-{}-probe-back", ::getpid());
    std::filesystem::remove_all(root);
    datagram_pair_t pair;
    if (!expect_true(pair.open(ucall_security_noise_kk_k, root), "the pair did not open")) return;
    raft_group_t& early = pair.receiver;
    raft_group_t& late = pair.sender;
    early.links[1].data_keying = pair_key_t::unkeyed_k;
    late.links[0].data_keying = pair_key_t::unkeyed_k;
    // The early replica's probe goes before the late one listens, and no probe comes due again.
    raft_group_t::send_probe(early, 1, pair.now);
    [[maybe_unused]] std::vector<std::byte> const lost = datagram_pair_t::take_queued(early);
    early.links[1].probe_due = (std::numeric_limits<std::uint64_t>::max)();
    raft_group_t::send_probe(late, 0, pair.now);
    late.links[0].probe_due = (std::numeric_limits<std::uint64_t>::max)();
    std::vector<std::byte> probe = datagram_pair_t::take_queued(late);
    raft_group_t::take_datagram(early, probe, pair.now);
    std::vector<std::byte> answer = datagram_pair_t::take_queued(early);
    raft_group_t::take_datagram(late, answer, pair.now);
    std::vector<std::byte> back = datagram_pair_t::take_queued(late);
    raft_group_t::take_datagram(early, back, pair.now);
    expect_true(late.links[0].data_keying == pair_key_t::keyed_k && early.links[1].data_keying == pair_key_t::keyed_k,
                "the late replica keyed {} and the early one {}", late.links[0].data_keying == pair_key_t::keyed_k,
                early.links[1].data_keying == pair_key_t::keyed_k);
    raft_group_t::consensus_t& engine = early.consensus;
    auto const times_its_answer = [&] {
        raft_group_t::send(early, 1, pair.now);
        return early.links[1].request_sent == pair.now;
    };
    expect_true(engine.campaign(pair.now) == ucall_status_success_k &&
                    engine.compose_vote_request(1, pair.now, early.composed) && times_its_answer(),
                "a pre-vote timed no round trip");
    expect_true(engine.stand(pair.now) == ucall_status_success_k &&
                    engine.compose_vote_request(1, pair.now, early.composed) && !times_its_answer(),
                "a vote timed the other replica's sync");
    expect_true(engine.lead(pair.now) == ucall_status_success_k && engine.compose_append(1, pair.now, early.composed) &&
                    !times_its_answer(),
                "an entry timed the follower's sync");
    engine.replicas[1].next_generation = engine.last_generation() + 1;
    engine.replicas[1].due = 0;
    expect_true(engine.compose_append(1, pair.now, early.composed) && times_its_answer(),
                "a heartbeat timed no round trip");
    expect_true(raft_group_t::save(early) == ucall_status_success_k && !early.links[1].request_sent,
                "a heartbeat in flight timed this replica's sync");
    std::filesystem::remove_all(root);
}

/** Mutated datagrams of every kind, plaintext and secured, reach the receive path: each one either
 *  holds its kind's body and decodes, or is dropped with nothing in the receiver moved. Secured, a
 *  datagram decodes only unchanged, as any edit breaks its tag, and data replayed decodes never. */
static void test_raft_group_drops_mutated_datagrams() {
    split_mix_generator_t generator {case_stream_key()};
    std::filesystem::path const root = std::filesystem::temp_directory_path() /
                                       fmt::format("ucall-raft-{}-datagrams", ::getpid());
    for (ucall_security_t const security : {ucall_security_none_k, ucall_security_noise_kk_k}) {
        std::filesystem::remove_all(root);
        datagram_pair_t pair;
        if (!expect_true(pair.open(security, root), "the pair did not open")) break;
        std::vector<datagram_seed_t> const seeds = seed_datagrams(pair);
        if (!expect_true(seeds.size() == 10, "seeded {} kinds", seeds.size())) break;
        raft_group_t& receiver = pair.receiver;
        std::uint64_t const digest = receiver.consensus.group_digest;
        for (datagram_seed_t const& seed : seeds) {
            std::vector<std::byte> datagram = seed.bytes;
            raft_group_t::take_datagram(receiver, datagram, pair.now);
            receiver.links[1].queued.clear();
        }
        bool const secured = security == ucall_security_noise_kk_k;
        for (std::size_t iteration = 0; iteration != scaled_iterations(5000); ++iteration) {
            datagram_seed_t const& seed = seeds[generator.below(seeds.size())];
            std::string const original(reinterpret_cast<char const*>(seed.bytes.data()), seed.bytes.size());
            std::string const mutated = mutate(original, generator);
            std::vector<std::byte> datagram(reinterpret_cast<std::byte const*>(mutated.data()),
                                            reinterpret_cast<std::byte const*>(mutated.data()) + mutated.size());
            bool const may_decode = secured ? mutated == original : decodes(datagram, digest);
            // Every answer may echo the receiver's latest request, which would time its round trip.
            receiver.links[1].request_sequence = seed.echo;
            receiver.links[1].request_sent = pair.now - 1;
            std::vector<std::uint64_t> const before = state_of(receiver);
            raft_group_t::take_datagram(receiver, datagram, pair.now);
            uc::raft::datagram_header_t header {};
            std::memcpy(&header, seed.bytes.data(), sizeof(header));
            if (!expect_true(may_decode || state_of(receiver) == before,
                             "a {} datagram of kind {} dropped as {:?} moved the receiver",
                             secured ? "secured" : "plain", static_cast<std::uint32_t>(header.kind), mutated))
                break;
            receiver.links[1].queued.clear();
        }
    }
    std::filesystem::remove_all(root);
}

#pragma endregion Datagrams

#pragma endregion Cases
#endif // UCALL_OS_POSIX_

void run_raft_cases([[maybe_unused]] sweep_cell_t const& cell, [[maybe_unused]] std::string const& cell_label) {
#if UCALL_OS_POSIX_
    if (cell.security == ucall_security_none_k && cell.backend == ucall_io_backend_posix_k &&
        cell.cpu_class_ceiling == ucall_cpu_class_unknown_k) {
        run_cell_case(cell_label, "test_raft_consensus_takes_stale_and_malformed_appends",
                      test_raft_consensus_takes_stale_and_malformed_appends);
        run_cell_case(cell_label, "test_raft_consensus_keeps_round_trips_across_terms",
                      test_raft_consensus_keeps_round_trips_across_terms);
        run_cell_case(cell_label, "test_raft_group_never_repeats_a_nonce", test_raft_group_never_repeats_a_nonce);
        run_cell_case(cell_label, "test_raft_group_ignores_replayed_probes", test_raft_group_ignores_replayed_probes);
        run_cell_case(cell_label, "test_raft_consensus_stays_safe_among_three",
                      test_raft_consensus_stays_safe_among_three);
        run_cell_case(cell_label, "test_raft_consensus_stays_safe_among_five",
                      test_raft_consensus_stays_safe_among_five);
        run_cell_case(cell_label, "test_raft_group_keys_both_sides_by_probing_back",
                      test_raft_group_keys_both_sides_by_probing_back);
        run_cell_case(cell_label, "test_raft_group_drops_mutated_datagrams", test_raft_group_drops_mutated_datagrams);
    }
    if (cell.security != ucall_security_none_k) return;
    run_cell_case(cell_label, "test_raft_group_commits_in_one_order", test_raft_group_commits_in_one_order, cell);
    run_cell_case(cell_label, "test_raft_group_survives_killed_replicas", test_raft_group_survives_killed_replicas,
                  cell);
    run_cell_case(cell_label, "test_raft_group_of_one", test_raft_group_of_one, cell);
    run_cell_case(cell_label, "test_raft_group_of_two", test_raft_group_of_two, cell);
    run_cell_case(cell_label, "test_raft_group_commits_secured", test_raft_group_commits_secured, cell);
    run_cell_case(cell_label, "test_raft_group_survives_secured", test_raft_group_survives_secured, cell);
    run_cell_case(cell_label, "test_raft_group_rejoins_after_quick_restarts",
                  test_raft_group_rejoins_after_quick_restarts, cell);
    run_cell_case(cell_label, "test_raft_group_refuses_other_replica_lists",
                  test_raft_group_refuses_other_replica_lists, cell);
    run_cell_case(cell_label, "test_raft_group_fails_over_within_round_trips",
                  test_raft_group_fails_over_within_round_trips, cell);
#if UCALL_WITH_POSIX
    if (cell.backend != ucall_io_backend_posix_k || cell.cpu_class_ceiling != ucall_cpu_class_unknown_k) return;
    run_cell_case(cell_label, "test_raft_group_commits_through_faults", test_raft_group_commits_through_faults, cell);
    run_cell_case(cell_label, "test_raft_group_survives_through_faults", test_raft_group_survives_through_faults, cell);
#endif
#endif // UCALL_OS_POSIX_
}

} // namespace unum::ucall::test::network
