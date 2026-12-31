# DPIShield 1.3.0

Lookups over HTTP/3, and it is your choice.

- The app can now ask its DNS resolvers over HTTP/3 (QUIC) instead of TCP
  where the resolver supports it, and falls back to TCP by itself when it does
  not. A connection that has gone quiet - after a pause, after sleep, after a
  change of network - costs one round trip less, and a lost packet no longer
  holds up every later answer. Measured on a home line: the first lookup after
  a quiet spell went from 65 ms to 42 ms. The lookups after it are the same
  either way. The difference shows on hotel wifi, a hotspot, and a line that
  keeps losing packets.
- It is off until you turn it on: Settings, "DNS over HTTP/3". If a network
  blocks QUIC, the app uses TCP and tries HTTP/3 again after a while, or when
  the network changes.
- New command: `dpishield doh-timing` measures your resolver's lookups on your
  line, over TCP and over QUIC, side by side.
- New command: `dpishield dns-path` says which transport your lookups are
  actually using at this moment, with one real lookup to prove it. Both print
  the resolver's host and never the account part of its address.
- The encrypted-client-hello lookups that keep some sites working now take the
  same path as every other lookup, with the same HTTP/3 and the same fallback.
- Nothing else changes. Same engine, same list, same certificate.

macOS 13 or later, on Apple Silicon.
