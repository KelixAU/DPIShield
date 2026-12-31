# DPIShield 1.2.0

Encrypted Client Hello is here. For a site that publishes an ECH key, the name
of the site is now encrypted inside the handshake, so a network watching the
connection cannot read it.

- **ECH for Safari.** DPIShield terminates the connection locally for sites that
  publish a key and reconnects to them with ECH, so the name goes out encrypted.
  Sites that do not publish a key are passed through untouched, byte for byte.
- **It finds the sites by itself.** Names that publish an ECH key are learned
  from DNS as you browse, so there is no list to maintain.
- **A site that cannot be opened still opens.** When the ECH path cannot get a
  connection through, the same connection goes to the usual engines, and the
  site is learned the way any other is. If a site publishes a key it then
  refuses, the refusal is remembered for half an hour and the site is tunnelled
  in the meantime rather than retried on every connection.
- **A connection cut after the site answers is noticed.** The site is checked
  and, if an engine opens it, learned. Nothing is replayed on the user's behalf,
  so a request is never sent twice.
- **Faster first visits.** Answers are cached for as long as their record says
  and an expired one is served while it refreshes, and the connection to the
  resolver is kept open, so the first lookup after a quiet spell no longer pays
  for setting it up. On a line where a cold lookup cost 0.2 to 0.4 s, it now
  costs about 0.12 s.
- **The command is `dpishield`.** The binary, the link on the PATH and every
  message say so. Installing over an older build removes the old `autodpi`
  binary and link. The install location, the launchd job and the app's bundle
  identifier are unchanged, so an upgrade keeps everything as it was.
- **The app is DPIShield's.** The settings page no longer carries the upstream
  project's donation cards or its author's wallet addresses. The licence and the
  credit to AutoDPI, which the GPL requires, are in `THIRD_PARTY.md` and in the
  About panel.
- **A cleaner paused shield.** Paused is the shield with a single bar instead of
  two, in the menu bar and in the app, and the two now show the same drawing.
- **Fixed:** a slow request that was an action could be sent a second time
  through an engine; a certificate that was installed without being trusted left
  every inspected page warning until it was trusted again.

macOS 13 or later, on Apple Silicon. The certificate authority that ECH needs is
created on first use and can be removed with the app in one command.
