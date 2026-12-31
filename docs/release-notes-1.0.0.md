# DPIShield 1.0.0

First release. DPIShield brings Encrypted Client Hello to Safari on macOS. For a site that publishes an ECH key, the network between you and the site cannot read the name you opened, in the handshake or in the DNS lookup before it. For a site without ECH, the name is still visible in the handshake; nothing on the Mac side can hide it.

What is not hidden either way is the server's address. A site with an address of its own is easier to guess at from that address; a site behind a shared one is much harder to guess.

## What it does

- Encrypts the site name in the TLS handshake for sites that publish an ECH key, so a network recording your traffic cannot read which site you opened.
- Answers the Mac's DNS lookups over HTTPS while it runs, so the name is not readable in a plain DNS query either, whatever the site supports.
- If the ECH engine cannot open a site, the same connection is handed to the normal engines instead of failing. The site opens and is learned like any other, so the next visit goes straight to the engine that works.
- Sites with no ECH key are tunnelled untouched, byte for byte, and the local certificate is never used for them.
- A menu bar app with one switch, off by default.

## What it installs

- A root daemon, so the engine runs without a password prompt each time.
- A local certificate authority, trusted in your system keychain. It is used only for sites that publish ECH; traffic to other sites does not touch it.

To remove everything, certificate included, in one command:

    sudo "/Library/Application Support/DPIShield/dpishield" uninstall --purge

## Requirements

macOS 13 or later, on Apple Silicon.

## Built on AutoDPI

DPIShield is a fork of AutoDPI, and most of what makes it work is its author's: the engine ladder, the learning, the menu bar app, the update machinery. DPIShield adds the ECH engine and the pieces around it. Thank you: https://github.com/Shuushi0/AutoDPI

GPL-3.0, with AutoDPI's notices kept. Not affiliated with the AutoDPI project.

## Verify the download

Each release ships `SHA256SUMS` and `SHA256SUMS.sig`, signed with the same key the app uses for its own updates:

    shasum -a 256 -c SHA256SUMS

## Known limits

- Only sites that publish an ECH key get the hidden name. For every other site the name is still readable in the handshake.
- The server's address is still visible. ECH hides the name, not where you connected.
- DNS is covered only while DPIShield is running.
- QUIC is refused while ECH is on, so a browser that would have used HTTP/3 falls back to TCP.
- macOS and Apple Silicon only.
- Uploads and form posts are not retried on the fallback path, so they wait for the ECH connection rather than risk being sent twice.
