# DPIShield 1.1.0

A few fixes, all from watching it run on a real Mac.

- A site your Mac has already opened on this network is given time to answer instead of being raced against an engine. Slow is not the same as blocked, and a busy Mac makes anything slow.
- One timeout no longer counts as evidence that a site is blocked. Twice within ten minutes does.
- Recent events no longer says "tlsrec error" about a connection tlsrec repaired. It was a labelling bug: the repair worked.

HTTP/3 stays off while ECH is on, as in 1.0. With it on, Safari can reach some ECH sites by a route that shows the site name, and hiding the name matters more than HTTP/3. Getting both needs the app to know which sites publish ECH before the first connection, and that is the next piece of work.
