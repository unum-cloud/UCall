# DNS Headers

`dns/` is the wire half of UCall's stub resolver: it reads the operating system's resolver settings, composes queries and decodes answers.
It opens no socket of its own, so [`network/`](../network/README.md) carries its packets and times its races.

## Files

- `types.hpp`: record types, answer verdicts, the RFC timing and size constants, and `resolver_options_t`.
- `configuration.hpp`: `read_system`, `parse_resolv_conf` and `find_host`, over `/etc/resolv.conf`, the hosts file and Windows adapters.
- `messages.hpp`: `wire_name_t`, `compose_query` and `decoded_answer_t`, one question out and one answer in.

## System Settings

A resolver that invents its own configuration disagrees with every other program on the machine.
`read_system` fills `resolver_options_t` the way glibc's stub would: nameservers, the search list and its options from `/etc/resolv.conf` on POSIX, and from the network adapters on Windows.
`find_host` answers a name from the hosts file first, with 4 bytes for an A record and 16 for an AAAA.

## Bounded Decoding

A DNS packet comes from the network, so nothing in it is trusted.
Every read is bounded by the packet, a compression pointer must point strictly before itself, and a decoded name holds at most __255__ bytes.
No packet can loop the decoder or read past its own end.
An answer is one of 6 verdicts in `answer_t`: addresses, an empty name, an absent name, a truncated answer, a failed server or a malformed packet.

## Address Races

`types.hpp` carries the constants of RFC 8305, the "Happy Eyeballs" rules for dialing over IPv6 and IPv4 at once.
An answered A record waits __50 ms__ for its AAAA before dialing, and the next connection attempt starts __250 ms__ after the last.
A UDP answer is at most __512__ bytes without EDNS, and a truncated one sends the question again over TCP.

## Limits

- __Stub only:__ it asks the configured nameservers recursive questions and never walks the hierarchy itself.
- __4 record types:__ A, AAAA, CNAME and SOA, enough to resolve a host and follow its aliases.
- __No settings of its own:__ everything comes from the operating system.
