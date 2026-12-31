# Changelog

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
