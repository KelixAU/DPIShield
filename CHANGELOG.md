# Changelog

## 1.3.3

- HTTP/3 to the resolver no longer falls back to TCP for good after one bad
  lookup. A lookup that failed on every server closed the QUIC connection under
  the queries still on it; each of those then failed without an answer, which
  closed it again, and the resolver was parked on TCP for two minutes, then ten,
  then thirty, then two hours, with nothing wrong with the network or the
  resolver. A failed lookup now closes the TCP connections only.
- A connection this side closed is no longer counted as the resolver refusing
  QUIC, so `dpishield dns-path` no longer reports a refusal that never happened:
  it says the connection was closed here.
- The resolver's QUIC connections go over one transport per socket, as quic-go
  requires, instead of a single-use transport per connection on a shared socket,
  which set a read deadline on the socket the next connection was reading from.
  The fallback route's socket is kept and reused rather than made, and left
  open, for every attempt.
- The QUIC connection keeps itself alive, so a quiet spell no longer costs a
  handshake, and one that is idle is let go of after a minute.

## 1.3.2

- The menu bar shield sits on the middle line of the menu bar. The drawings
  carried their own padding, one pixel above the shield and three below it, and
  the app centres the drawing rather than the shield, so the shield rode half a
  point high next to the system's icons. All seven states are re-padded, at
  every scale.

## 1.3.1

- A site may publish several HTTPS records, each describing a different
  service: one for HTTP/3 with an encrypted-hello key, one for ordinary
  connections without a key. The engine took the first record that had a key,
  so it offered a key that was not meant for the connection it was making; the
  site refused it ("server rejected ECH") and the page was opened without ECH.
  It now reads the record that matches the connection it makes.
- A name whose key is only for HTTP/3 is no longer routed through the ECH
  engine, so it is not delayed for a handshake that could never work.

## 1.3.0

- The resolver's queries go over HTTP/3 where it answers and over TCP where it
  does not, behind Settings, "DNS over HTTP/3", off by default. The first lookup
  after a quiet spell costs one round trip less: 65 ms to 42 ms on the line this
  was measured on. A resolver that refuses QUIC is asked over TCP and tried over QUIC again later.
- `dpishield doh-timing` measures a resolver's lookups from the machine the
  service runs on, over TCP and over QUIC, and `dpishield dns-path` says which
  transport the lookups are really using, with one real lookup behind it.
- A refused QUIC handshake no longer leaves the service on TCP for good: the
  resolver is tried again over QUIC after two minutes, then after longer waits,
  and at once when the network changes.

## 1.2.1

- A site whose direct connection keeps being reset is learned after three
  repairs in half an hour, instead of being repaired and forgotten every time.
  Apple's image servers did exactly that: the probe answered, the browser's
  connections were cut, and each visit paid for both.
- The program's source directory is in the repository again: an ignore rule
  matched it, so the published tree could not be built from a clone.

## 1.2.0

Encrypted Client Hello for Safari, and the app is DPIShield's own.

- ECH: for a site that publishes a key, the connection is terminated locally and
  made again with ECH, so the site name is encrypted in the handshake. Sites
  without a key are passed through untouched.
- The names that publish a key are learned from DNS while browsing; there is no
  list to keep.
- A site the ECH path cannot open goes to the usual engines on the same
  connection and is learned like any other. A site that publishes a key and then
  refuses it is tunnelled for half an hour instead of being retried every time.
- A connection cut after the site answers is reported and the site checked;
  nothing is replayed, so a request is never sent twice.
- Answers are cached for their record's lifetime with serve-stale, and the
  resolver connection is kept open, so the first lookup after a quiet spell no
  longer pays for TCP and TLS.
- The command is `dpishield`. Installing over an older build removes the old
  `autodpi` binary and link; the install root, launchd label and bundle
  identifier are unchanged, so an upgrade keeps its state.
- The settings page no longer shows the upstream project's donation cards or its
  author's wallet addresses. The licence and the AutoDPI credit are in
  `THIRD_PARTY.md` and the About panel.
- Paused is a shield with a single bar, in the menu bar and in the app, and both
  draw the same shield.
- Fixed: an action (POST, PUT, PATCH, DELETE) could be sent a second time through
  an engine after a slow first attempt; a certificate installed without a trust
  setting left every inspected page warning until it was trusted again.

## 1.1.1

The new look, and a tidier donate panel.

- The app icon is the green Split shield, and the shield is slimmer, in the menu
  bar too.
- The donate panel no longer lists the AutoDPI author's Bitcoin and Tether
  addresses; DPIShield's own address has a QR code.

## 1.1.0

- A slow site is not a blocked one: a site that only times out is never listed.
- A repaired connection reads as repaired in the journal instead of as an error.
- The list is re-checked on a schedule, and an entry whose engine no longer
  opens it is looked at again.

## 1.0.0

First release of DPIShield, a macOS app that brings Encrypted Client Hello to
Safari, built on AutoDPI 1.0.1.

- Encrypted Client Hello for sites that publish an ECH key, with the site name
  hidden in the handshake.
- DNS over HTTPS while the app runs.
- A fallback that hands any site the ECH engine cannot open to the normal
  engines on the same connection, and lets it be learned like any other.
- Menu bar app, one switch, off by default.
- Updates from its own signed releases.

Earlier history belongs to AutoDPI: https://github.com/Shuushi0/AutoDPI
