# DPIShield 1.3.1

One fix, in the encrypted-hello engine.

- Some sites publish their encrypted-hello key for HTTP/3 only, and a second
  record for ordinary connections with no key at all. The app read the first
  record it found, so it offered a key that was not meant for the connection
  it was making. The site refused it, the journal said "server rejected ECH",
  and the page opened without ECH. It now reads the record that matches the
  connection it makes, so those sites are left alone and no key is wasted.
- A name whose key is only for HTTP/3 is no longer sent through the ECH engine
  at all.

Nothing else changes.

macOS 13 or later, on Apple Silicon.
