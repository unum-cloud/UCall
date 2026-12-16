/**
 *  @file verification/raft/protocol.pml
 *  @author Ash Vardanian
 *  @date December 14, 2026
 *  @brief Spin model of @c consensus in @c include/ucall/raft/consensus.hpp: three replicas trading
 *      votes and appends as datagrams that may be lost, duplicated and reordered.
 *
 *  Every handler is one step, and what it changed is durable before anything it composed leaves, as
 *  the host syncs @c unsaved first, unless @c save_before_answer is off for votes. A proposal is
 *  the exception: its entry waits for the round's @c save, which comes before any append leaves
 *  unless @c sync_before_append is off, and which alone counts the leader's own log towards a
 *  majority unless @c count_when_synced is off. A crash keeps the synced log, term and vote, and
 *  drops every later entry. An append carries at most one entry, as a small @c max_datagram_bytes
 *  caps them. Each channel between two replicas holds @c channel_depth datagrams, at most
 *  @c datagram_limit are in flight at once, and a send past either is lost.
 *
 *  - At most one replica leads each term.
 *  - Two logs holding an entry of one term at one generation hold the same entries up to it.
 *  - Every leader holds each entry committed in an earlier term, and no generation commits twice.
 *  - A replica's commit never decreases and never passes its log's end.
 */
#define replicas 3
#define majority 2
#define no_replica 255

/** Roles, as @c role_t names them. */
#define follower 0
#define candidate 1
#define leader 2

/** Datagram kinds; a vacant slot holds none. */
#define no_datagram 0
#define vote_request 1
#define vote_answer 2
#define append_request 3
#define append_answer 4

/** Commit rules a follower may take from an append. */
#define never_lower 0
#define leader_bounded 1

/** The knobs: the code's choices, each of which a verification line may override. */
#ifndef commit_rule
#define commit_rule never_lower
#endif
#if commit_rule != never_lower && commit_rule != leader_bounded
#error "commit_rule is never_lower or leader_bounded"
#endif
#ifndef skip_matching
#define skip_matching true
#endif
#ifndef current_term_only
#define current_term_only true
#endif
#ifndef save_before_answer
#define save_before_answer true
#endif
#ifndef sync_before_append
#define sync_before_append true
#endif
#ifndef count_when_synced
#define count_when_synced true
#endif
#if channel_depth < 1 || channel_depth > 2
#error "channel_free reads the first and last slot of a channel, so a channel holds one or two"
#endif

/** The slot of datagram @p k in the channel from replica @p from to replica @p to, and back. */
#define channel_slot(from, to, k) (((from) * (replicas - 1) + (to) - ((to) > (from))) * channel_depth + (k))
#define slot_count (replicas * (replicas - 1) * channel_depth)
#define sender_of(s) ((s) / channel_depth / (replicas - 1))
#define receiver_of(s) ((s) / channel_depth % (replicas - 1) + ((s) / channel_depth % (replicas - 1) >= sender_of(s)))
#define channel_free(from, to)                                                                             \
    (network[channel_slot(from, to, 0)].kind == no_datagram ||                                             \
     network[channel_slot(from, to, channel_depth - 1)].kind == no_datagram)

/** @c consensus::term_at: the term of the entry at @p generation of replica @p m, or zero past its
 *  end. */
#define term_at(m, generation) ((generation) == 0 || (generation) > last[m] -> 0 : log[m].terms[(generation) - 1])
#define record_of(m, j) ((m) * replicas + (j))

/** Whether the round of leader @p m reached its appends, which follow its sync. */
#define may_append(m) (!sync_before_append || saved_last[m] == last[m])
#define min_of(a, b) ((a) < (b) -> (a) : (b))
#define max_of(a, b) ((a) > (b) -> (a) : (b))

/** One datagram: its kind, the sender's term, and the fields its kind fills. A vote request
 *  carries the last generation and its term, an append the previous generation and its term, the
 *  commit and the one entry's term, zero for a heartbeat, and an answer the matched generation. */
typedef datagram_t {
    byte kind;
    byte term;
    byte generation;
    byte generation_term;
    byte commit;
    byte entry_term;
    bit granted
}

/** One replica's log: the term of the entry at each generation, the first at index zero. */
typedef log_t { byte terms[log_capacity] }

byte term[replicas];                       // consensus::term
byte voted_for[replicas];                  // consensus::voted_for
byte role[replicas];                       // consensus::role
byte commit[replicas];                     // consensus::commit
byte last[replicas];                       // consensus::last_generation
log_t log[replicas];                       // consensus::entries
byte next_generation[replicas * replicas];    // replica_t::next_generation, by leader and replica
byte matched_generation[replicas * replicas]; // replica_t::matched_generation, by leader and replica
byte votes[replicas];                      // a candidate's granted replica_t::vote, one bit per replica
byte saved_term[replicas];                 // the term the log replays
byte saved_vote[replicas];                 // the vote the log replays
byte saved_last[replicas];                 // the last entry the log replays
bit unsaved[replicas];                     // consensus::unsaved holds a vote record
datagram_t network[slot_count];

byte led[max_term + 1];                   // ghost: replicas that led each term
byte committed_term[log_capacity + 1];    // ghost: the term of the entry committed at each generation
byte committed_in[log_capacity + 1];      // ghost: the earliest term a replica committed it in

/* Scratch of one step, never carried to the next. */
hidden byte receiver, sender, seen, generation, counted, cursor, vacant, raised, granted, complete;

/** Starts every replica with no vote, as an empty log replays. */
inline boot() {
    voted_for[0] = no_replica; voted_for[1] = no_replica; voted_for[2] = no_replica;
    saved_vote[0] = no_replica; saved_vote[1] = no_replica; saved_vote[2] = no_replica
}

/** Clears what replica @p m keeps only while it stands or leads, which @c stand and @c lead
 *  rewrite before reading. */
inline forget_records(m) {
    votes[m] = 0;
    next_generation[record_of(m, 0)] = 0; next_generation[record_of(m, 1)] = 0; next_generation[record_of(m, 2)] = 0;
    matched_generation[record_of(m, 0)] = 0; matched_generation[record_of(m, 1)] = 0;
    matched_generation[record_of(m, 2)] = 0
}

/** Puts a datagram from @p from to @p to in the first vacant slot of their channel; a full
 *  channel or network loses it. */
inline send(from, to, sent_kind, sent_term, sent_generation, sent_generation_term, sent_commit, sent_entry_term,
            sent_granted) {
    counted = 0;
    cursor = 0;
    do
    :: cursor < slot_count -> counted = counted + (network[cursor].kind != no_datagram); cursor++
    :: else -> break
    od;
    vacant = channel_slot(from, to, 0);
    if
    :: network[vacant].kind != no_datagram -> vacant = channel_slot(from, to, channel_depth - 1)
    :: else
    fi;
    if
    :: network[vacant].kind == no_datagram && counted < datagram_limit ->
       network[vacant].kind = sent_kind;
       network[vacant].term = sent_term;
       network[vacant].generation = sent_generation;
       network[vacant].generation_term = sent_generation_term;
       network[vacant].commit = sent_commit;
       network[vacant].entry_term = sent_entry_term;
       network[vacant].granted = sent_granted
    :: else
    fi
}

/** Empties slot @p s. */
inline clear(s) {
    network[s].kind = 0; network[s].term = 0; network[s].generation = 0; network[s].generation_term = 0;
    network[s].commit = 0; network[s].entry_term = 0; network[s].granted = 0
}

/** Drops the entries of replica @p m from @p from on, as @c consensus::truncate_from does. */
inline truncate_from(m, from) {
    cursor = from;
    do
    :: cursor <= last[m] -> log[m].terms[cursor - 1] = 0; cursor++
    :: else -> break
    od;
    last[m] = from - 1
}

/** @c consensus::follow_term for @p seen, at least the term of replica @p m: a later term forgets
 *  the vote, which waits in @c unsaved. */
inline follow_term(m, seen) {
    role[m] = follower;
    forget_records(m);
    if
    :: seen > term[m] -> term[m] = seen; voted_for[m] = no_replica; unsaved[m] = 1
    :: else
    fi
}

/** Raises the commit of replica @p m to @p target, noting each entry it commits. */
inline raise_commit(m, target) {
    cursor = commit[m] + 1;
    do
    :: cursor <= target ->
       assert(committed_term[cursor] == 0 || committed_term[cursor] == term_at(m, cursor));
       committed_term[cursor] = term_at(m, cursor);
       if
       :: committed_in[cursor] == 0 || committed_in[cursor] > term[m] -> committed_in[cursor] = term[m]
       :: else
       fi;
       cursor++
    :: else -> break
    od;
    commit[m] = target
}

/** @c consensus::advance_commit: the last generation a majority stored, if this term appended
 *  it. */
inline advance_commit(m) {
    generation = last[m];
    do
    :: generation > commit[m] && (!current_term_only || term_at(m, generation) == term[m]) ->
       counted = (matched_generation[record_of(m, 0)] >= generation) +
                 (matched_generation[record_of(m, 1)] >= generation) +
                 (matched_generation[record_of(m, 2)] >= generation);
       if
       :: counted >= majority -> raise_commit(m, generation)
       :: else -> generation--
       fi
    :: else -> break
    od;
    generation = 0 // a d_step must not end on a break out of a loop
}

/** Counts leader @p m's own log towards a majority. */
inline count_own_log(m) { matched_generation[record_of(m, m)] = last[m]; advance_commit(m) }

/** The host's @c save of replica @p m: its term, vote and entries sync, and then
 *  @c consensus::count_synced counts a leader's. */
inline save(m) {
    saved_term[m] = term[m]; saved_vote[m] = voted_for[m]; saved_last[m] = last[m]; unsaved[m] = 0;
    if
    :: count_when_synced && role[m] == leader -> count_own_log(m)
    :: else
    fi
}

/** Two logs holding one entry at one generation hold the same entries up to it. */
inline logs_match(a, b) {
    cursor = min_of(last[a], last[b]);
    do
    :: cursor > 0 && log[a].terms[cursor - 1] != log[b].terms[cursor - 1] -> cursor--
    :: else -> break
    od;
    do
    :: cursor > 0 -> assert(log[a].terms[cursor - 1] == log[b].terms[cursor - 1]); cursor--
    :: else -> break
    od
}
inline all_logs_match() { logs_match(0, 1); logs_match(0, 2); logs_match(1, 2) }

/** @c consensus::stand: replica @p m votes for itself in the next term, synced before it asks. */
inline stand(m) {
    term[m]++;
    role[m] = candidate;
    voted_for[m] = m;
    forget_records(m);
    votes[m] = 1 << m;
    save(m)
}

/** @c consensus::lead: replica @p m leads its term, holding every entry committed earlier, and
 *  appends its term's empty entry, which the caller saves. */
inline lead(m) {
    led[term[m]]++;
    assert(led[term[m]] == 1);
    cursor = 1;
    do
    :: cursor <= log_capacity ->
       assert(committed_in[cursor] == 0 || committed_in[cursor] >= term[m] ||
              (last[m] >= cursor && log[m].terms[cursor - 1] == committed_term[cursor]));
       cursor++
    :: else -> break
    od;
    role[m] = leader;
    forget_records(m);
    next_generation[record_of(m, 0)] = last[m] + 1; next_generation[record_of(m, 1)] = last[m] + 1;
    next_generation[record_of(m, 2)] = last[m] + 1;
    last[m]++;
    log[m].terms[last[m] - 1] = term[m];
    all_logs_match();
    if
    :: !count_when_synced -> count_own_log(m)
    :: else
    fi
}

/** @c consensus::propose: leader @p m appends an entry of its term, volatile until @c save. */
inline propose(m) {
    last[m]++;
    log[m].terms[last[m] - 1] = term[m];
    if
    :: !count_when_synced -> count_own_log(m)
    :: else
    fi
}

/** @c consensus::compose_vote_request from candidate @p m to replica @p j, asked again whenever
 *  their channel has room, as datagram votes are. */
inline compose_vote_request(m, j) { send(m, j, vote_request, term[m], last[m], term_at(m, last[m]), 0, 0, 0) }

/** @c consensus::compose_append from leader @p m to replica @p j, with at most one entry. */
inline compose_append(m, j) {
    generation = next_generation[record_of(m, j)] - 1;
    send(m, j, append_request, term[m], generation, term_at(m, generation), commit[m], term_at(m, generation + 1), 0)
}

/** @c consensus::answer_vote for the request in slot @p s. */
inline answer_vote(s) {
    receiver = receiver_of(s);
    sender = sender_of(s);
    seen = network[s].term;
    if
    :: seen > term[receiver] -> follow_term(receiver, seen)
    :: else
    fi;
    complete = network[s].generation_term > term_at(receiver, last[receiver]) ||
               (network[s].generation_term == term_at(receiver, last[receiver]) &&
                network[s].generation >= last[receiver]);
    granted = seen == term[receiver] && complete &&
              (voted_for[receiver] == no_replica || voted_for[receiver] == sender);
    if
    :: granted && voted_for[receiver] != sender -> voted_for[receiver] = sender; unsaved[receiver] = 1
    :: else
    fi;
    if
    :: save_before_answer -> save(receiver)
    :: else
    fi;
    send(receiver, sender, vote_answer, term[receiver], 0, 0, 0, 0, granted)
}

/** @c consensus::take_vote for the answer in slot @p s. */
inline take_vote(s) {
    receiver = receiver_of(s);
    sender = sender_of(s);
    seen = network[s].term;
    if
    :: seen > term[receiver] -> follow_term(receiver, seen); save(receiver)
    :: seen == term[receiver] && role[receiver] == candidate && network[s].granted ->
       votes[receiver] = votes[receiver] | (1 << sender);
       if
       :: (votes[receiver] & 1) + ((votes[receiver] >> 1) & 1) + ((votes[receiver] >> 2) & 1) >= majority ->
          lead(receiver);
          save(receiver)
       :: else
       fi
    :: else
    fi
}

/** @c consensus::store_entries for the append in slot @p s that replica @p m answers. */
inline store_entries(m, s) {
    generation = network[s].generation;
    if
    :: network[s].entry_term != 0 ->
       generation++;
       if
       :: skip_matching && term_at(m, generation) == network[s].entry_term
       :: else ->
          if
          :: generation <= last[m] -> truncate_from(m, generation)
          :: else
          fi;
          log[m].terms[generation - 1] = network[s].entry_term;
          last[m] = generation
       fi
    :: else
    fi;
    if
    :: !skip_matching && last[m] > generation -> truncate_from(m, generation + 1)
    :: else
    fi;
    if
    :: commit_rule == never_lower -> raised = max_of(commit[m], min_of(network[s].commit, generation))
    :: commit_rule == leader_bounded && network[s].commit > commit[m] -> raised = min_of(network[s].commit, generation)
    :: else -> raised = commit[m]
    fi;
    assert(raised >= commit[m] && commit[m] <= last[m] && raised <= last[m]);
    raise_commit(m, raised);
    all_logs_match()
}

/** @c consensus::answer_append for the append in slot @p s. */
inline answer_append(s) {
    receiver = receiver_of(s);
    sender = sender_of(s);
    seen = network[s].term;
    granted = 0;
    generation = 0;
    if
    :: seen >= term[receiver] ->
       if
       :: seen > term[receiver] || role[receiver] != follower -> follow_term(receiver, seen)
       :: else
       fi;
       if
       :: network[s].generation <= last[receiver] &&
          term_at(receiver, network[s].generation) == network[s].generation_term ->
          store_entries(receiver, s);
          granted = 1
       :: else -> generation = min_of(last[receiver], network[s].generation - 1)
       fi
    :: else
    fi;
    save(receiver);
    send(receiver, sender, append_answer, term[receiver], generation, 0, 0, 0, granted)
}

/** @c consensus::take_append for the answer in slot @p s. */
inline take_append(s) {
    receiver = receiver_of(s);
    sender = sender_of(s);
    seen = network[s].term;
    if
    :: seen > term[receiver] -> follow_term(receiver, seen); save(receiver)
    :: seen == term[receiver] && role[receiver] == leader && network[s].granted &&
       network[s].generation <= last[receiver] ->
       matched_generation[record_of(receiver, sender)] =
           max_of(matched_generation[record_of(receiver, sender)], network[s].generation);
       next_generation[record_of(receiver, sender)] = matched_generation[record_of(receiver, sender)] + 1;
       advance_commit(receiver)
    :: seen == term[receiver] && role[receiver] == leader && !network[s].granted ->
       next_generation[record_of(receiver, sender)] =
           max_of(1, min_of(next_generation[record_of(receiver, sender)] - 1, network[s].generation + 1))
    :: else
    fi
}

/** The datagram in slot @p s reaches its receiver. */
inline deliver(s) {
    if
    :: network[s].kind == vote_request -> answer_vote(s)
    :: network[s].kind == vote_answer -> take_vote(s)
    :: network[s].kind == append_request -> answer_append(s)
    :: network[s].kind == append_answer -> take_append(s)
    fi
}

/** The datagram in slot @p s arrives once, arrives and stays to arrive again, or is lost; @p s is
 *  the caller's local, zeroed after. */
inline take(s) {
    if
    :: d_step { deliver(s); clear(s); s = 0 }
    :: d_step { deliver(s); s = 0 }
    :: d_step { clear(s); s = 0 }
    fi
}

/** A crash of replica @p m: the synced log, term and vote replay, and nothing else stays. */
inline crash(m) {
    if
    :: last[m] > saved_last[m] -> truncate_from(m, saved_last[m] + 1)
    :: else
    fi;
    term[m] = saved_term[m];
    voted_for[m] = saved_vote[m];
    unsaved[m] = 0;
    role[m] = follower;
    commit[m] = 0;
    forget_records(m)
}
