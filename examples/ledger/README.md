# Atomic Account Transfers

A small ledger over SmashTable's `locked_store<strict_serializable_hash_map<uint64_t, uint64_t>>`, where accounts 1 and 2 start with 1000 integer units each.

## What It Shows

A transfer reads both accounts and stages the debit and credit in one strictly serializable transaction, so both changes publish together or neither does.
`POST /batch/transfers/{from}/{to}` takes the same amount body through a batch endpoint, whose callback runs the same transfer handler for each request.
Each transfer commits independently, and a batch is not one transaction.

Insufficient funds, unrepresentable balances and transaction conflicts return 409.
Malformed numbers return 400, missing accounts return 404 and allocation failures return 503.
Amounts and balances use unsigned 64-bit integer units rather than floating point.

## Running

Start the server, move 75 units and read both accounts:

```sh
build_release/ucall_example_ledger --backend posix --threads 1 --port 8545
curl http://127.0.0.1:8545/accounts/1
curl -X POST http://127.0.0.1:8545/transfers/1/2 --data-binary '75'
curl http://127.0.0.1:8545/accounts/2
```

## The Transfer

Once both balances are read and checked, the handler stages both writes and commits them as one:

```cpp
status = transaction.upsert({from, source - amount});
if (st::succeeded(status)) status = transaction.upsert({to, destination + amount});
if (st::succeeded(status)) status = transaction.stage();
if (st::succeeded(status)) status = transaction.commit();
if (st::failed(status)) return reply_error(server, std::move(request), status);
[[maybe_unused]] uc::status_t const replied = server.reply_content(std::move(request), ucall_http_status_ok_k,
                                                                   {}, "committed\n");
```

The service keeps everything in memory, without authentication, persistence or payment integration.
A timeout after submission leaves the caller uncertain whether a transfer committed, so production retries would need an idempotency key stored in the same transaction.
