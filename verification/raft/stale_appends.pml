/**
 *  @file verification/raft/stale_appends.pml
 *  @author Ash Vardanian
 *  @date December 14, 2026
 *  @brief One leader's appends reaching its followers late, twice or never:
 *      @c consensus::store_entries and @c consensus::take_append in
 *      @c include/ucall/raft/consensus.hpp.
 *
 *  Replica 0 leads term 1 and proposes up to two entries after its empty one, so logs hold three.
 *  Each channel holds two datagrams and four are in flight at most, so an append resent beside one
 *  that is late, or one arriving twice, reaches the follower after a later append. Replica 2's
 *  answers alone may commit.
 *
 *  - A follower's commit never decreases and never passes the entries it stored.
 *
 *  @verify pass sc
 *  @verify fail sc commit_rule=leader_bounded: a follower that takes the leader's commit bounded by
 *      the append's last entry lowers its commit when an append overtaken by a later one arrives
 *  @verify fail sc skip_matching=false: a follower that truncates its log after every append drops
 *      entries it committed when an append overtaken by a later one arrives
 */
#define max_term 1
#define log_capacity 3
#define channel_depth 2
#define datagram_limit 4
#include <raft/protocol.pml>

/** The leader: proposes and sends each follower what it lacks, or a heartbeat. */
proctype leading(byte t) {
end_leading:
    do
    :: d_step { last[t] < log_capacity; propose(t); save(t) }
    :: d_step { channel_free(t, 1); compose_append(t, 1) }
    :: d_step { channel_free(t, 2); compose_append(t, 2) }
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
           :: network[8].kind != no_datagram -> chosen = 8
           :: network[9].kind != no_datagram -> chosen = 9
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
        run leading(0);
        run datagrams(1)
    }
}
