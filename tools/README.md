# UCall Tools

`ucall` is the command-line client for one HTTP or Noise call, a proxy between plaintext and Noise, and the Noise keys both use.
It serves operators testing a service by hand and scripts that branch on an answer's status.

## Commands

`UCALL_BUILD_TOOLS=ON` builds the client, and every install with `UCALL_BUILD_LIBRARIES=ON` ships it beside the libraries.

| Command                             | Does                                                        |
| :---------------------------------- | :---------------------------------------------------------- |
| `ucall [flags] URL`                 | One call, printing the answer's body                        |
| `ucall proxy --listen ... --to ...` | Forwards every request between plaintext and Noise          |
| `ucall keygen FILE`                 | Writes a fresh Noise private key and prints its public half |

## Calling

A call sends one request and prints the body as it streams in, so a download larger than any buffer still lands whole:

```sh
ucall -d @body.json http://127.0.0.1:8080/echo
ucall -i -H 'accept: text/csv' -o rows.csv http://127.0.0.1:8080/rows
ucall --key client.key --server-key server.pub http+noise://10.0.0.7:8546/whoami
```

The verb defaults to GET, or POST when a body is given.
An `http+noise://` URL needs `--server-key` and dials Noise IK, so the client never trusts a server it was not told about.
Without `--key` it calls under a fresh identity drawn for the run.
The exit code is 0 for a 2xx answer, the status's hundreds digit for 3xx to 5xx, 1 when the call fails and 2 for a malformed command line.

## Proxy

The proxy is one server event loop with a client bound to it, so one thread admits and forwards.
Every request goes on with its verb, target and fields, except the hop-by-hop ones, and an upstream failure answers 502.

```sh
ucall proxy --listen 127.0.0.1:8080 --to http+noise://10.0.0.7:8546 --key proxy.key --server-key server.pub
ucall proxy --listen 0.0.0.0:8546 --security xx --key proxy.key --peer-key laptop.pub --to http://127.0.0.1:8080
```

The first form lets plaintext tools such as `curl` reach a Noise service, and the second puts Noise in front of a plaintext one, admitting only the listed peers.
The proxy prints the address it listens on, and the first `SIGINT` or `SIGTERM` stops it once every request in flight is answered, exiting 130, while a second ends it at once.

## Keys

`ucall keygen FILE` writes the private key as hexadecimal, readable by its owner alone, and prints the public half to share with peers.
It refuses to replace a file already there.
Every `--key`, `--server-key` and `--peer-key` reads the same hexadecimal spelling from a file.

## Flags

| Flag                  | Meaning                                                           |
| :-------------------- | :---------------------------------------------------------------- |
| `-X VERB`             | The verb: GET, POST, PUT, DELETE, PATCH, HEAD or OPTIONS          |
| `-H 'name: value'`    | One header line, repeatable                                       |
| `-d TEXT`, `-d @FILE` | The body, from text or a file, and `-d @-` reads standard input   |
| `-i`                  | Prints the status line and every response field before the body   |
| `-o FILE`             | Writes the body to a file, replaced only once the answer is whole |
| `--key FILE`          | This side's Noise private key                                     |
| `--server-key FILE`   | The server's public key, pinning it for `http+noise://`           |
| `--timeout 30s`       | The call's deadline, and the longest a body may stall             |
| `--listen HOST:PORT`  | The proxy's own address                                           |
| `--to URL`            | The proxy's upstream, `http://` or `http+noise://`                |
| `--security xx\|ik`   | Noise on the proxy's listening side                               |
| `--peer-key FILE`     | A client key an XX proxy admits, repeatable                       |

The other files here, `server.hpp`, `arguments.hpp` and `landing.hpp`, hold the flags, polling threads and shutdown that the native examples and the benchmark server share; [the benchmark guide](../bench/README.md#server-counters) lists those flags.
