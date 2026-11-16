# TLS test fixtures (TEST ONLY)
A throw-away certificate authority and a server certificate for `nova-test.local`
(also 10.0.2.2 and 127.0.0.1), used by `tools/nova.py test` to check TLS inside Linux
apps on NOVA (ADR-0022 N3). The CA's private key was deleted after signing; `server.key`
is public on purpose: these protect nothing and are trusted nowhere but the `lxtls` test cell.
