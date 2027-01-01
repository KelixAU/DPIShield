# DPIShield

<p align="center">
  <img src="docs/icon.png" width="128" alt="DPIShield">
</p>

<p align="center">
  <a href="https://github.com/KelixAU/DPIShield/releases/latest">Download the latest release</a>
</p>

Your network can see which server your browser connects to. For a site that supports ECH, it should not be able to read the name of the site you asked for, and while DPIShield is running it cannot: the name is encrypted in the handshake, and the DNS lookup that came before it goes over HTTPS.

For a site that does not support ECH, the name is still visible in the handshake. Nothing on the Mac side can hide that. Those sites go through the fallback engines instead, which are there for a different job: opening sites a network blocks.

What is not hidden either way is the address of the server you connected to. A site with an address of its own is easier to guess at from that address. A site behind a shared one is much harder to guess.

DPIShield is a small menu bar app for Safari on macOS (Apple silicon) that gets you past DPI blocking and adds Encrypted Client Hello until Apple ships it. Encrypted Client Hello is the part of TLS that hides the site name inside the encrypted handshake, and DPIShield sends DNS lookups over HTTPS too, so for those sites the name is not visible in the handshake or in the lookup before it. Sites that do not support ECH, or that a network blocks, go through the same fallback engines AutoDPI uses, and each site is learned once so it opens quickly the next time.

## Why ECH is in this project

Safari has no ECH support yet. Until Apple ships it, the way to get it on a Mac is a small local engine in front of Safari, which needs a certificate your Mac trusts. Getting past blocks is AutoDPI's work. DPIShield adds this so the site name is hidden too, where the site supports it. When Safari does ECH natively, this part will have done its job.

## What it does

Two layers, doing different jobs.

**Getting around the block.** Blocking on a school, office or hotel network usually works by reading the first packet of a connection, finding the site name in it, and dropping the connection. DPIShield sends that first packet in a shape the filter does not recognise: one engine splits it into two pieces, one shuffles it the way a broken network stack would, and one puts a decoy name in front of the real one. The filter cannot find what it looks for, so the connection goes through. None of that encrypts anything; it is about not being recognised.

**Learning.** When a connection is reset or answered with a fake reply, DPIShield opens that same connection another way, remembers the site for the network you are on, and sends later visits the way that works. A site that only times out is never listed, so a slow line cannot poison the list.

**Hiding the name, where the site allows it.** The third piece is ECH. For a site that publishes an ECH key, the site name inside the handshake is encrypted, so a network recording traffic cannot read it. If the ECH path cannot open a site, the same connection is handed to the engines above and the site is learned as usual.

**Lookups over HTTP/3, where the line allows it.** The app asks its DNS resolvers over HTTP/3 when they support it and over TCP when they do not, so the first lookup after a quiet spell costs one round trip less. It is a switch in Settings, and it is off until you turn it on.

It works at the network layer: every app, no VPN account, no proxy to configure.

## What it installs on your Mac

This part matters, so it is up front rather than buried:

- a root daemon, so the engine can run without asking for a password each time;
- a local certificate authority, trusted in your system keychain.

That certificate exists for one reason. For Safari to use ECH, the connection has to be terminated locally, and that needs a certificate the Mac trusts. It is used for sites that publish ECH and for nothing else. Traffic to sites that do not publish ECH does not touch it.

To remove all of it, certificate included, in one command:

    sudo "/Library/Application Support/DPIShield/dpishield" uninstall --purge

## Install

1. Download `DPIShield-1.3.0.dmg` from the [releases page](https://github.com/KelixAU/DPIShield/releases).
2. Open it, drag DPIShield to Applications, and open it.
3. Settings, then turn on Enable ECH.

macOS 13 or later, on Apple Silicon.

## Updates

The app updates itself from its own [signed releases](https://github.com/KelixAU/DPIShield/releases), so there is nothing to download by hand after the first install. Each release also brings in the latest changes from AutoDPI: the base is merged in release by release, so fixes and improvements from it keep arriving here. They are not pulled in automatically between releases.

## Limits worth knowing

- Only sites that publish an ECH key get the hidden name. For every other site the name is still readable in the handshake.
- The server's address is still visible. ECH hides the name, not where you connected.
- DNS is only covered while DPIShield is running. With it off, lookups are whatever the Mac would do anyway.
- QUIC is refused while ECH is on, so a browser that would have used HTTP/3 falls back to TCP.
- macOS only, Apple Silicon only.
- If macOS refuses to trust the certificate, the switch turns itself back off and shows the one command that fixes it, rather than leaving ECH on with a certificate nothing trusts.
- Uploads and form posts are not retried on a second connection, so they wait for the ECH path instead of risking being sent twice.

## Supporting it

DPIShield is free and stays free. If it saves you something and you want to put something back, there are two separate places to do it:

- **This project.** Bitcoin only: `bc1qmqpttj5elqpzp2gwnunx73yv5tgtkmsrm3yyay`. Send it on the Bitcoin network. Anything sent on another network is lost, and there is no way to get it back.
- **AutoDPI, which this is built on.** Its author's GitHub Sponsors page is in the app's donate panel, marked as his, and on [his project page](https://github.com/Shuushi0/AutoDPI).

Neither is expected. A star on the repo helps just as much.

## Licence and credit

GPL-3.0, the same licence as AutoDPI, with its notices kept. Built on AutoDPI: https://github.com/Shuushi0/AutoDPI

Not affiliated with the AutoDPI project.
