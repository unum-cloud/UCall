/**
 *  @file verification/raft/restarts.pml
 *  @author Ash Vardanian
 *  @date December 14, 2026
 *  @brief Elections across a crash: @c consensus::stand, @c consensus::answer_vote and
 *      @c consensus::take_vote in @c include/ucall/raft/consensus.hpp, with the host syncing
 *      @c unsaved before any answer leaves.
 *
 *  Three replicas stand for terms up to two, lead, and send heartbeats and their empty entries,
 *  with at most three datagrams in flight. One replica may crash once, coming back with the term
 *  and vote its log replays.
 *
 *  - At most one replica leads each term.
 *
 *  @budget 4096
 *  @verify pass sc
 *  @verify fail sc save_before_answer=false: a grant answered before its record syncs is
 *      forgotten by a crash, so the restarted replica grants a second vote in that term and two
 *      replicas lead the term
 */
#define max_term 2
#define log_capacity 2
#define channel_depth 1
#define datagram_limit 3
#define crashes 1
#include <raft/protocol.pml>

byte crashed; // crashes so far

/** One replica: stands once its election wait passed, asks for votes, sends appends, syncs a
 *  record it answered before, and may crash. */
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
    :: d_step { unsaved[t]; save(t) }
    :: d_step { crashed < crashes; crashed++; crash(t) }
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
