/**
 *  @file verification/raft/unsynced_entries.pml
 *  @author Ash Vardanian
 *  @date December 16, 2026
 *  @brief A leader crashing between a proposal and the round's sync: @c raft_group::take_proposal,
 *      @c raft_group::append_proposals, @c raft_group::save and @c raft_group::send_requests in
 *      @c include/ucall/network/raft.hpp over @c consensus::propose and @c consensus::count_synced.
 *
 *  Replica 0 leads term 1 with its empty entry synced, and proposes one entry, which stays volatile
 *  until a sync of its own. Any one replica may crash once, at any step, dropping what it never
 *  synced, and any may stand for term 2, with at most two datagrams in flight.
 *
 *  - Every leader holds each entry committed in an earlier term.
 *  - No generation commits two entries.
 *
 *  @verify pass sc
 *  @verify pass sc sync_before_append=false: an append may overtake the leader's sync as long as
 *      the leader counts its own log only once synced, so a majority always stored what commits
 *  @verify pass sc count_when_synced=false: a leader counting an entry before its sync commits
 *      nothing early while no follower has seen the entry
 *  @verify fail sc sync_before_append=false count_when_synced=false: with neither, one follower's
 *      answer commits an entry the leader never synced, the leader crashes and drops it, and it
 *      and the replica that never received it elect a leader of term 2 without it
 */
#define max_term 2
#define log_capacity 3
#define channel_depth 1
#define datagram_limit 2
#define crashes 1
#include <raft/protocol.pml>

byte crashed; // crashes so far

/** One replica: leads, proposes once in term 1, syncs and sends appends, or stands and asks for
 *  votes, and may crash. */
proctype replica(byte t) {
end_replica:
    do
    :: d_step { role[t] != leader && term[t] < max_term; stand(t) }
    :: d_step { role[t] == candidate && channel_free(t, (t + 1) % replicas);
                compose_vote_request(t, (t + 1) % replicas) }
    :: d_step { role[t] == candidate && channel_free(t, (t + 2) % replicas);
                compose_vote_request(t, (t + 2) % replicas) }
    :: d_step { role[t] == leader && term[t] == 1 && last[t] == 1; propose(t) }
    :: d_step { saved_last[t] != last[t]; save(t) }
    :: d_step { role[t] == leader && may_append(t) && channel_free(t, (t + 1) % replicas);
                compose_append(t, (t + 1) % replicas) }
    :: d_step { role[t] == leader && may_append(t) && channel_free(t, (t + 2) % replicas);
                compose_append(t, (t + 2) % replicas) }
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

init {
    atomic {
        boot();
        term[0] = 1; term[1] = 1; term[2] = 1;
        voted_for[0] = 0; voted_for[1] = 0; voted_for[2] = 0;
        save(0); save(1); save(2);
        lead(0);
        save(0);
        run replica(0);
        run replica(1);
        run replica(2);
        run datagrams(3)
    }
}
