# DPIShield 1.3.3

One fix: DNS over HTTP/3 stays on.

With Settings, "DNS over HTTP/3" on, the resolver could end up on TCP for hours
at a time with nothing wrong with the network. One lookup that failed closed the
QUIC connection under the queries still on it; each of those then failed without
an answer, which closed it again, and the resolver was set aside for two
minutes, then ten, then thirty, then two hours.

- A failed lookup now closes the TCP connections only, never the QUIC one.
- A connection this side closed is no longer counted as the resolver refusing
  QUIC. `dpishield dns-path` says which of the two it was.
- The resolver's QUIC connections share one socket and one transport, as
  quic-go requires, instead of a new single-use transport per connection on a
  shared socket.
- The connection keeps itself alive, so a quiet spell no longer costs a
  handshake, and one that is idle is let go of after a minute.

`dpishield dns-path` is what says whether the switch is doing anything: with it
on and QUIC getting through, it reads "Lookups: HTTP/3 (QUIC)", and a "QUIC
note" line means the connection was closed here rather than refused.

Nothing else changes.

macOS 13 or later, on Apple Silicon.
