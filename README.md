# DNS Wire-Format & DoH Packet Inspector (`dns-wire`)

A zero-dependency Cloudflare Worker utility for decoding and building RFC 1035 binary DNS packets and RFC 8484 DNS-over-HTTPS (DoH) payloads.

## Endpoints

- `GET /` — Interactive dark/light web inspector.
- `GET /health` — Health check returning `{"ok":true}`.
- `POST /api/decode` — Decodes hex or base64url DNS wire packets into header flags, questions, resource records (A, AAAA, CNAME, NS, PTR, MX, TXT, SOA, SRV, OPT/EDNS0), and compression pointer offsets.
- `POST /api/build` — Encodes a valid RFC 1035 DNS query packet with optional RD, EDNS0 (1232B UDP), and DNSSEC DO flags, returning hex, base64url, and a ready-to-run Cloudflare DoH URL.