/**
 *  @file verification/raft/leader_completeness.pml
 *  @author Ash Vardanian
 *  @date December 14, 2026
 *  @brief Figure 8 of the Raft paper: @c consensus::advance_commit, @c consensus::answer_append and
 *      @c consensus::answer_vote in @c include/ucall/raft/consensus.hpp across four terms.
 *
 *  Three replicas stand for terms up to four, the fewest that replay Figure 8 with three, and each
 *  leader's empty entry is the only kind of entry, so logs hold four. At most two datagrams are in
 *  flight, a request and its answer. A replica whose last entry is of a later term can win the
 *  votes of a majority that stored an earlier term's entry, and overwrite it.
 *
 *  - Every leader holds each entry committed in an earlier term.
 *  - Logs match up to every entry they share, and no generation commits two entries.
 *
 *  @budget 8192: four terms, the fewest that replay Figure 8 with three replicas, take 23M states
 *  @verify pass sc
 *  @verify fail sc current_term_only=false: a leader counting an earlier term's entry commits it
 *      once a majority stored it, and a replica holding a later term's entry at that generation
 *      then wins an election and overwrites it
 */
#define max_term 4
#define log_capacity 4
#define channel_depth 1
#define datagram_limit 2
#include <raft/protocol.pml>

/** One replica: stands once its election wait passed, asks for votes and sends appends. */
proctype replica(byte t) {
end_replica:
    do
    :: d_step { role[t] != leader && term[t] < max_term; stand(t) }
    :: d_step { role[t] == candidate && channel_free(t, (t + 1) % replicas);
                compose_vote_request(t, (t + 1) % replicas) }
    :: d_step { role[t] == candidate && channel_free(t, (t + 2) % replicas);
                compose_vote_request(t, (t + 2) % replicas) }
    :: d_step { role[t] == leader && channel_free(t, (t + 1) % replicas); compose_append(t, (t + 1) % replicas) }
    :: d_step { role[t] == leader && channel_free(t, (t + 2) % replicas); compose_append(t, (t + 2) % replicas) }
    od
}

/** The network, delivering any datagram in flight. */
proctype datagrams(byte t) {
    byte chosen;
end_datagrams:
    do
    :: atomic {
           if
           :: network[0].kind != no_datagram -> chosen = 0
           :: network[1].kind != no_datagram -> chosen = 1
           :: network[2].kind != no_datagram -> chosen = 2
           :: network[3].kind != no_datagram -> chosen = 3
           :: network[4].kind != no_datagram -> chosen = 4
           :: network[5].kind != no_datagram -> chosen = 5
           fi;
           take(chosen)
       }
    od
}

init { atomic { boot(); run replica(0); run replica(1); run replica(2); run datagrams(3) } }
