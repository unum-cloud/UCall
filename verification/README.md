# Verification

Model checking for the words UCall's threads share, the stages a connection leaves by and the Raft groups servers host: reply segments, the replied queue, the reply claim, batch rings, response pools, bound clients, transport stages, elections and the replicated log.
[Spin](https://spinroot.com) checks each protocol as a Promela model, and [GenMC](https://github.com/MPI-SWS/genmc) checks the C++ against ForkUnion's atomic references where it fits.

- `segment_links.pml`: a replier linking an exchange's reply segments while the loop adopts and retires them.
- `replied_queue.pml`: the loop's intrusive queue of replied exchanges, its wake-up, and an exchange living twice.
- `claims.pml`, `claims.cpp`: two repliers claiming one exchange while the loop detaches its closed connection.
- `batch_ring.pml`: event loops depositing requests into a batch endpoint's ring while its polling owner collects, sleeps and ends abandoned ones.
- `response_pool.pml`: a client's responses freed from other threads, and the pool outliving the client.
- `client_binding.pml`: freeing a client bound to a server's event loop from another thread.
- `transport_stages.pml`: one server connection's stages from open to idle, through lingers, cancels, releases and resets.
- `raft/protocol.pml`: the steps of a Raft replica that the next four scenarios share: votes, appends, commits, syncs and crashes.
- `raft/leader_completeness.pml`: three replicas standing across four terms, the Raft paper's Figure 8.
- `raft/restarts.pml`: elections across a crash that replays the synced term and vote.
- `raft/stale_appends.pml`: one leader's appends reaching its followers late, twice or never.
- `raft/unsynced_entries.pml`: a leader crashing between a proposal and the sync of its round.
- `raft/forwarded_proposals.pml`: a follower forwarding two proposals under one ID to its leader.

## Running

`./check.sh` runs every model, and `./check.sh <file>...` only those; the GenMC clients run when `GENMC` names its executable.
The runner comes from the `forkunion` submodule, `git submodule update --init forkunion`, or from the checkout `FORKUNION_SOURCE` names.
ForkUnion's [verification README](https://github.com/ashvardanian/ForkUnion/blob/main/verification/README.md) documents the runner, the `@verify` grammar, the include roots and the memory budgets.

Each model's header names the functions it mirrors and lists its `@verify` lines.
A `pass` line is the header's own choice, and every `fail` or `stuck` line flips one knob to show what that choice protects.

## What the Models Found

- The loop parks the segment its cursor rests on, or a replier links onto a record it no longer owns: [`segment_links.pml`](segment_links.pml).
- The loop clears an exchange's listed bit before adopting, or a push landing in between is never queued again: [`segment_links.pml`](segment_links.pml).
- A segment's link is stored with a release, or the loop reads a payload from before it was written: [`segment_links.pml`](segment_links.pml), [`replied_queue.pml`](replied_queue.pml).
- The loop drains the replied queue once more after announcing sleep, and acquires both the clear and the awake mark of its wake word: [`replied_queue.pml`](replied_queue.pml).
- A reused exchange keeps its listed bit and resets its stage, or a late listing queues one link twice and recycles a free exchange again: [`replied_queue.pml`](replied_queue.pml).
- `detach` sets the detached bit with a release and a claimer loads the state with an acquire, or the claimer misses that its connection left: [`claims.pml`](claims.pml), [`claims.cpp`](claims.cpp).
- A batch owner reads the ring's tail once more after announcing sleep, or a deposit that found it awake is never taken: [`batch_ring.pml`](batch_ring.pml).
- The tail add, not the slot store, delivers a deposited request to the owner, which waits on a claimed slot until its store lands: [`batch_ring.pml`](batch_ring.pml).
- A free pushes its response before subtracting the pool's count, or the client drains a pool the freer still writes: [`response_pool.pml`](response_pool.pml).
- With three responses out, a relaxed push leaks one, so the push releases: [`response_pool.pml`](response_pool.pml).
- The owner of a bound client only stores its binding word, and the loop alone fails and deletes its connections: [`client_binding.pml`](client_binding.pml).
- A reset close holds its connection in `closed_holding_k` until the releases of what it sent arrive, or the connection turns idle under them: [`transport_stages.pml`](transport_stages.pml).
- A Raft leader counts its own log towards a majority only once synced, or an append that overtook the sync commits an entry a crash then drops: [`raft/unsynced_entries.pml`](raft/unsynced_entries.pml).

## What Is Not Covered

The models prove less than the code does, and these parts rest on tests, fuzzing and review instead.

- __Small instances:__ each model checks two or three threads and a few exchanges, segments or responses, so a bug needing more never appears.
- __Raft's clock:__ elections, heartbeats and resends may happen at any step, so the models prove what a group never does, while how soon it elects a leader rests on tests.
- __Two memory models:__ the models run under sequential consistency and RC11, and only `claims.cpp` checks compiled C++ through GenMC; the others mirror the functions their headers name by hand.
- __Kernel queues:__ io_uring, epoll, kqueue, IOCP and Registered I/O are not modeled, so the order and failures of completions are taken as each kernel documents them.
- __Parsers:__ HTTP framing, routing, multipart, percent-decoding and DNS answers are checked by the seeded properties of `test/properties.hpp` and the libFuzzer harnesses in `test/fuzz/`, not by these models.
- __Cryptography:__ the Noise handshake and records are checked against test vectors, and ML-KEM-768 relies on mlkem-native's own HOL-Light and CBMC proofs, while X25519, AES-256-GCM and SHA-256 have no formal proof here.
- __Bindings:__ the Python, Rust, Go and Mojo layers above the C ABI keep their own thread rules, which no model covers.
