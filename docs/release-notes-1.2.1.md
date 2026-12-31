# DPIShield 1.2.1

A site that keeps getting cut is learned.

- Some sites - Apple's image servers are the standing example - reset the
  direct connection again and again while answering a probe on the first try.
  DPIShield repaired every one of those connections and then forgot the site, so
  the next visit paid for the same reset and the same repair. A site repaired
  three times in half an hour is now learned, and the usual re-test takes it off
  again if the engine stops being needed.
- The source on GitHub is complete again. The program's own source directory was
  missing from the published tree, so a clone could not be built; it is there
  now, and the packaging refuses to go ahead if it is ever missing again.
- Nothing else changes. Same engine, same list, same certificate.

macOS 13 or later, on Apple Silicon.
