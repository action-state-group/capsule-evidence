### Fixed (capsulectl): `commitment find` cancels in-flight HTTPS requests with the command context

`commitment find` previously built its HTTPS carrier and live-check requests with `http.NewRequest`, ignoring the caller's context. It now builds them with `http.NewRequestWithContext` using the command's context while preserving the client's 20 s timeout, public-address dial check, and no-redirect policy.

A cancelled run now reports no verdict, and pins no node it had not finished judging: a fetch it cut off says nothing about the carrier or the node.
