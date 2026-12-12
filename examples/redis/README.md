# A Small Key-Value Service

An HTTP alternative to a remote key-value service, with binary values and conditional writes, over SmashTable's `locked_store<strict_serializable_hash_map<...>>`.
It speaks HTTP rather than the Redis RESP protocol.

## What It Shows

Every request runs in one strictly serializable transaction, so the read of a revision and its conditional update commit together and a stale writer never overwrites a concurrent change.

| Request                                       | Result                                           |
| :-------------------------------------------- | :----------------------------------------------- |
| `PUT /kv/{key}` with a binary body            | Replace the value; return its revision in `ETag` |
| `GET /kv/{key}`                               | Return the stored bytes and revision, or 404     |
| `DELETE /kv/{key}`                            | Remove the value, or return 404                  |
| `PUT` with `If-None-Match: *`                 | Create only if absent; otherwise return 412      |
| `PUT` or `DELETE` with `If-Match: "revision"` | Change only that revision; otherwise return 412  |

The same methods at `/batch/kv/{key}` use a batch endpoint whose callback reuses the individual handler, and batching never combines writes into one transaction.
Keys are the raw, case-sensitive path suffix after `/kv/` or `/batch/kv/`, embedded slashes included, with percent escapes left encoded, and empty values are valid.
`If-Match` takes a single strong ETag or `*`, not ETag lists or weak validators, and `GET` with `If-None-Match: *` returns 304 with the current ETag when the key exists.
Revision tokens come from transaction generations, so deleting and recreating a key never restores an old revision while the process lives.

## Running

Start the server, write a value, read it and try to create it again:

```sh
build_release/ucall_example_redis --backend posix --threads 1 --port 8545
curl -i -X PUT http://127.0.0.1:8545/kv/message --data-binary 'hello'
curl -i http://127.0.0.1:8545/kv/message
curl -i -X PUT http://127.0.0.1:8545/kv/message -H 'If-None-Match: *' --data-binary 'overwrite'
```

## The Commit

Once the preconditions passed, a PUT stores the body under the transaction's generation and a DELETE erases the key, in the same commit:

```cpp
if (verb == ucall_verb_put_k) {
    // ... the body is copied into `result.bytes`
    result.revision = transaction.generation();
    auto [stored, copy_status] = result.copy();
    if (st::failed(copy_status)) return reply_error(server, std::move(request), copy_status);
    status = transaction.upsert({std::move(key), std::move(stored)});
}
else if (verb == ucall_verb_delete_k) status = transaction.erase(key);
if (st::succeeded(status)) status = transaction.stage();
if (st::succeeded(status)) status = transaction.commit();
```

A successful response follows publication of the commit, transaction conflicts return 409 and allocation failures return 503.
This is one in-memory process, without persistence, replication, eviction or failover, so a restart loses both data and revision history.
Its consistency claim covers local committed transactions, not distributed availability or durability, and it binds loopback by default with no authentication.
