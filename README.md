# DPIShield

Your network can see which server your browser connects to. For a site that supports ECH, it should not be able to read the name of the site you asked for, and while DPIShield is running it cannot: the name is encrypted in the handshake, and the DNS lookup that came before it goes over HTTPS.

For a site that does not support ECH, the name is still visible in the handshake. Nothing on the Mac side can hide that. Those sites go through the fallback engines instead, which are there for a different job: opening sites a network blocks.

What is not hidden either way is the address of the server you connected to. A site with an address of its own is easier to guess at from that address. A site behind a shared one is much harder to guess.

DPIShield is a small menu bar app for macOS that does this. It uses Encrypted Client Hello, the part of TLS that hides the site name inside the encrypted handshake, and it sends DNS lookups over HTTPS, so for those sites the name is not visible in the handshake or in the lookup before it. Sites that do not support ECH, or that a network blocks, go through the same fallback engines AutoDPI uses, and each site is learned once so it opens quickly the next time.

## Why it exists

Safari does not support ECH yet. Until Apple ships it, the only way to get it on a Mac is to put a local engine in front of Safari's connections, and that is what this is.

It is built on AutoDPI, and that is not a footnote: the engine ladder, the learning, the menu bar app and the update machinery are AutoDPI's work. DPIShield adds the ECH engine and the pieces it needs. Thank you to its author: https://github.com/Shuushi0/AutoDPI

## What it does

- **Encrypted Client Hello, for sites that publish an ECH key.** The site name inside the TLS handshake is encrypted, so a network that records traffic cannot read which site you opened.
- **DNS over HTTPS, for everything.** While it runs, the Mac's DNS lookups are answered over HTTPS through the tunnel, so the name is not readable in a plain DNS query either, whatever the site supports.
- **A fallback that keeps you browsing.** If the ECH engine cannot open a site, the same connection is handed to the normal engines instead of failing. The site opens, and it is learned like any other site, so the next visit goes straight to the engine that works. Nothing to restart, nothing to configure.
- **Sites without ECH are passed through untouched.** If a site publishes no ECH key, its traffic is tunnelled byte for byte, and the local certificate is never used for it. Its name stays visible in the handshake.
- **One switch.** Settings has a single control for it, off by default.

## What it installs on your Mac

This part matters, so it is up front rather than buried:

- a root daemon, so the engine can run without asking for a password each time;
- a local certificate authority, trusted in your system keychain.

That certificate exists for one reason. For Safari to use ECH, the connection has to be terminated locally, and that needs a certificate the Mac trusts. It is used for sites that publish ECH and for nothing else. Traffic to sites that do not publish ECH does not touch it.

To remove all of it, certificate included, in one command:

    sudo "/Library/Application Support/DPIShield/autodpi" uninstall --purge

## Install

1. Download `DPIShield-1.0.0.dmg` from the releases page.
2. Open it, drag DPIShield to Applications, and open it.
3. Settings, then turn on Enable ECH.

macOS 13 or later, on Apple Silicon.

## Updates

The app updates itself from its own signed releases, so there is nothing to download by hand after the first install. Each release also brings in the latest changes from AutoDPI: the base is merged in release by release, so fixes and improvements from it keep arriving here. They are not pulled in automatically between releases.

## Limits worth knowing

- Only sites that publish an ECH key get the hidden name. For every other site the name is still readable in the handshake.
- The server's address is still visible. ECH hides the name, not where you connected.
- DNS is only covered while DPIShield is running. With it off, lookups are whatever the Mac would do anyway.
- QUIC is refused while ECH is on, so a browser that would have used HTTP/3 falls back to TCP.
- macOS only, Apple Silicon only.
- If macOS refuses to trust the certificate, the switch turns itself back off and shows the one command that fixes it, rather than leaving ECH on with a certificate nothing trusts.
- Uploads and form posts are not retried on a second connection, so they wait for the ECH path instead of risking being sent twice.

## Licence and credit

GPL-3.0, the same licence as AutoDPI, with its notices kept. Built on AutoDPI: https://github.com/Shuushi0/AutoDPI

Not affiliated with the AutoDPI project.
