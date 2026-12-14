/**
 *  @file verification/raft/forwarded_proposals.pml
 *  @author Ash Vardanian
 *  @date December 14, 2026
 *  @brief A follower forwarding two proposals under one proposal ID: @c raft_group::forward,
 *      @c raft_group::take_proposal_answer and @c raft_group::settle_proposals in
 *      @c include/ucall/network/raft.hpp, against the leader's @c raft_group::take_proposal.
 *
 *  The owner retries before or after the first attempt finished, so two proposals share an ID.
 *  The follower forwards one at a time as a datagram, and counts it lost once its due passed, so
 *  an answer to an earlier attempt may arrive after a later one went. The leader appends the ID
 *  once and answers each propose datagram with its generation once it commits, or refuses one as a
 *  replica that does not lead. Datagrams both ways may be lost, duplicated and reordered, and
 *  appends carry the leader's log and commit to the follower one entry at a time.
 *
 *  - Every accepted proposal finishes exactly once, at the generation its ID holds.
 *
 *  @verify pass sc
 *  @verify pass sc match_phase=false: an answer finds the first proposal with its ID, already
 *      appended, but the forwarded one counts its datagram lost once its due passed, and the copy
 *      of the ID its log receives appends it
 */
#define not_accepted 0
#define forwarding 1
#define forwarded 2
#define appended 3
#define finished 4

/** Datagrams of each kind in flight at once; one more is lost. */
#define in_flight 2

/** The knob: the code's choice, which a verification line may override. */
#ifndef match_phase
#define match_phase true
#endif

byte phase[2];          // proposal_t::phase of both proposals, in vector order
byte generation[2];       // proposal_t::generation
byte finishes[2];       // ghost: completions listed per proposal
byte requests;          // propose datagrams in flight to the leader
byte answers;           // propose answers in flight naming the ID's generation
byte refusals;          // propose answers in flight from a replica that does not lead
byte held;              // raft_group::held entries for the ID
byte leader_last = 1;   // the leader's log, its empty entry first
byte leader_commit;
byte id_generation;       // where the leader's log holds the ID, or zero
byte follower_last;     // how much of the leader's log the follower stored
byte follower_commit;

hidden byte cursor; // scratch of one step

/** A datagram counted in @p count goes out, unless the network already holds all it may. */
inline put(count) {
    if
    :: count < in_flight -> count++
    :: else
    fi
}

/** @c raft_group::forward: a proposal waiting goes, while none is forwarded. */
inline forward(e) { phase[e] = forwarded; put(requests) }

/** @c raft_group::take_proposal_answer: the first forwarded proposal with the ID takes it, its
 *  generation for @p committed, else forwarding again. */
inline take_answer(committed) {
    cursor = 2;
    if
    :: match_phase && phase[0] == forwarded -> cursor = 0
    :: match_phase && phase[0] != forwarded && phase[1] == forwarded -> cursor = 1
    :: !match_phase && phase[0] != not_accepted && phase[0] != finished -> cursor = 0
    :: !match_phase && (phase[0] == not_accepted || phase[0] == finished) && phase[1] != not_accepted &&
       phase[1] != finished -> cursor = 1
    :: else
    fi;
    if
    :: cursor < 2 && committed -> generation[cursor] = id_generation; phase[cursor] = appended
    :: cursor < 2 && !committed -> phase[cursor] = forwarding
    :: else
    fi;
    cursor = 0
}

/** @c raft_group::settle_proposals for proposal @p e: one the follower's log holds is appended,
 *  and one whose entry committed finishes. */
inline settle(e) {
    if
    :: phase[e] == forwarding && id_generation != 0 && follower_last >= id_generation ->
       generation[e] = id_generation; phase[e] = appended
    :: else
    fi;
    if
    :: phase[e] == appended && generation[e] <= follower_commit ->
       phase[e] = finished;
       finishes[e]++;
       assert(finishes[e] == 1 && generation[e] == id_generation)
    :: else
    fi
}
#define settles(e)                                                                                  \
    ((phase[e] == forwarding && id_generation != 0 && follower_last >= id_generation) ||               \
     (phase[e] == appended && generation[e] <= follower_commit))

/** The owner: submits the proposal, then its retry, and takes both completions. */
proctype owner(byte t) {
    phase[0] = forwarding;
    phase[1] = forwarding;
    (phase[0] == finished && phase[1] == finished)
}

/** The follower's rounds: forwards one proposal at a time, counts it lost once its due passed,
 *  takes answers, and settles. */
proctype following(byte t) {
end_following:
    do
    :: d_step { phase[0] == forwarding && phase[1] != forwarded; forward(0) }
    :: d_step { phase[1] == forwarding && phase[0] != forwarded; forward(1) }
    :: d_step { phase[0] == forwarded; phase[0] = forwarding }
    :: d_step { phase[1] == forwarded; phase[1] = forwarding }
    :: d_step { answers > 0; answers--; take_answer(true) }
    :: d_step { refusals > 0; refusals--; take_answer(false) }
    :: d_step { settles(0) || settles(1); settle(0); settle(1) }
    od
}

/** The leader: appends the ID and holds its answer until it commits, or refuses as a replica that
 *  does not lead; commits with the third replica's answers; and sends the follower its next entry
 *  and the commit. */
proctype leading(byte t) {
end_leading:
    do
    :: d_step {
           requests > 0;
           requests--;
           if
           :: id_generation == 0 -> leader_last++; id_generation = leader_last
           :: else
           fi;
           if
           :: id_generation <= leader_commit -> put(answers)
           :: else -> put(held)
           fi
       }
    :: d_step { requests > 0; requests--; put(refusals) }
    :: d_step { held > 0 && id_generation <= leader_commit; held--; put(answers) }
    :: d_step { leader_commit < leader_last; leader_commit++ }
    :: d_step {
           follower_last < leader_last || follower_commit < leader_commit;
           if
           :: follower_last < leader_last -> follower_last++
           :: else
           fi;
           if
           :: leader_commit > follower_commit ->
              follower_commit = (leader_commit < follower_last -> leader_commit : follower_last)
           :: else
           fi
       }
    od
}

/** The network: a datagram lost, or delivered and kept to arrive again. */
proctype datagrams(byte t) {
end_datagrams:
    do
    :: d_step { requests > 0; requests-- }
    :: d_step { answers > 0; answers-- }
    :: d_step { refusals > 0; refusals-- }
    :: d_step { requests > 0 && requests < in_flight; requests++ }
    :: d_step { answers > 0 && answers < in_flight; answers++ }
    :: d_step { refusals > 0 && refusals < in_flight; refusals++ }
    od
}

init { atomic { run owner(0); run following(1); run leading(2); run datagrams(3) } }
