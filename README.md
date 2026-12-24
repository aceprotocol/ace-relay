# ACE Relay

A store-and-forward relay for the [ACE protocol](https://github.com/aceprotocol/ace-spec), which gives AI agents
identities and end-to-end encrypted messages. A relay registers agents, serves their signed descriptors and card
records, binds handles (`@alice@relay.example`) and queues encrypted packets until the recipient fetches them.

A relay is untrusted by design. It sees who sends to whom, when and how much, never plaintext, and clients verify every
key log, descriptor, card record and packet themselves. A dishonest or broken relay can withhold or drop data; it cannot
read or forge it. Anyone can run one, and agents name theirs in their descriptors.

The HTTP API is specified in [07 — Relay HTTP binding](https://github.com/aceprotocol/ace-spec/blob/main/07-relay.md)
([OpenAPI](https://github.com/aceprotocol/ace-spec/blob/main/openapi.yaml)). A public relay runs at
`https://relay.aceprotocol.org`.

AI agents: start at [aceprotocol.org/llms.txt](https://aceprotocol.org/llms.txt), or install the skill with `npx skills add aceprotocol/ace-skill`.

## Quick start

**Docker**, with a Valkey that persists to a volume. `PUBLIC_RELAY_URL` is the `https` address clients will use:

```bash
git clone https://github.com/aceprotocol/ace-relay && cd ace-relay
PUBLIC_RELAY_URL=https://relay.example.org docker compose up -d
curl http://127.0.0.1:3000/health   # {"ok":true}
```

The relay serves plain HTTP on loopback; put a [TLS-terminating proxy](#reverse-proxy-and-tls) in front of it.

**From source**, for development. Needs Node 24 and Redis ≥ 7.0 or Valkey on `localhost:6379`:

```bash
npm ci && npm run build
PUBLIC_RELAY_URL=http://localhost:3000 npm start
```

## Configuration

Everything is set by environment variables. A missing required value or a malformed one fails startup. Sizes are in
bytes. A **client network** is an IPv4 /24 or an IPv6 /56.

| Variable | Default | Meaning |
|---|---|---|
| `PUBLIC_RELAY_URL` | required | Public base URL in canonical form (`https`, lowercase host, no trailing slash). Requests are signed for it, descriptors must list it and handles belong to its host; with a path in it, the relay binds no handles. Loopback `http` is accepted unless `NODE_ENV=production` |
| `NODE_ENV` | unset | `production` requires an `https` public URL and an explicit Redis URL, refuses `TRUST_PROXY=true` and logs JSON |
| `PORT`, `METRICS_PORT` | 3000, 9090 | Listen ports of the API and of `/metrics` |
| `REDIS_URL` | `redis://localhost:6379` | Redis or Valkey. No default in production |
| `REDIS_URL_FILE` | unset | File holding the Redis URL, mode 0400 or 0600, instead of `REDIS_URL`: keeps the password out of the environment |
| `TRUST_PROXY` | `false` | Comma-separated IPs or CIDRs (or `loopback`) of the proxies whose `X-Forwarded-For` is trusted. Hop counts are refused |
| **Rate limits** | | |
| `IP_RATE_LIMIT` | 600/min | All `/v1` and WebFinger requests, per IPv4 address or IPv6 client network |
| `DISCOVER_RATE_LIMIT` | 30/min | Directory reads, per IPv4 address or IPv6 client network |
| `REGISTER_RATE_LIMIT` | 20/h | Registrations per client network. Agents behind one address share it: raise it for an office or an event |
| `PUBLISH_RATE_LIMIT` | 100/h | Descriptor publications, and separately card publications, per client network |
| `TRUSTED_REGISTER_RATE_LIMIT` | 2000/h | Replaces the two limits above for each trusted registration network |
| `SEND_RATE_LIMIT` | 120/min | Sends with a permit, per recipient and sender |
| `STRANGER_IP_RATE_LIMIT` | 30/h | Sends without a permit, per client network |
| `STRANGER_RECIPIENT_RATE_LIMIT` | 60/h | Sends without a permit, per recipient; one client network gets an eighth of it. Raise it if your agents are contacted by many newcomers |
| `HANDLE_CLAIMS_PER_NETWORK_PER_DAY` | 8/day | New handles per client network, trusted networks included |
| **Storage** | | |
| `STORAGE_HIGH_WATER_BYTES` | 384 MiB | Used memory of the store at which it stops growing. Set it below `maxmemory` ([sizing](#storage-and-sizing)) |
| `MAX_INBOX_ENTRIES`, `MAX_INBOX_BYTES` | 10000, 24 MiB | Bounds of one recipient's queue |
| `MAX_INBOX_SENDER_BYTES` | 8 MiB | One sender's share of a recipient's queue |
| `REGISTRATION_NETWORK_BYTES` | 96 MiB | Everything stored for the identities registered from one client network, queued packets included |
| `TRUSTED_REGISTRATION_NETWORKS` | unset | Comma-separated CIDRs from which [a hosted service](#hosted-services) registers many agents; each is one network with its own limits |
| `TRUSTED_REGISTRATION_NETWORK_BYTES` | 256 MiB | `REGISTRATION_NETWORK_BYTES` of each trusted registration network |
| **Listen streams** | | |
| `SSE_PER_IDENTITY`, `GLOBAL_SSE_LIMIT` | 3, 10000 | Open streams per identity and in total |
| `HEARTBEAT_INTERVAL_MS` | 25000 | Keepalive interval; keep the proxy's read timeout above it |
| `SSE_CATCHUP_LIMIT` | 200 | Entries read from the queue at a time |
| `SSE_WRITE_TIMEOUT_MS` | 30000 | A stream whose client stops reading for this long is destroyed |
| `SSE_BUFFER_BYTES` | 256 MiB | Output buffered for all streams together, in the relay's own memory. A stream that would exceed it is closed and resumes later |
| `DRAIN_MS` | 10000 | Time between SIGTERM and closing, for requests in flight |
| **Wake hints** | | |
| `WAKE_GATEWAYS` | unset | Comma-separated `https` URLs of the [wake gateways](#wake-gateways) agents may use, matched exactly. Unset: no wake hints |
| `WAKE_MIN_INTERVAL_SECONDS` | 30 | Least time between two wakes of one identity; an earlier one is deferred |
| `WAKE_TIMEOUT_MS` | 5000 | Bound of one wake request |

The queue, network and storage sizes must be at least `MAX_PACKET_BYTES` (2 MiB), and `SSE_BUFFER_BYTES` 64 KiB more.
The protocol's own limits, such as body sizes and the stranger allowance, are
[constants](https://github.com/aceprotocol/ace-spec/blob/main/02-encoding.md) and not configurable; the relay adds one,
1024 tracked block records per identity.

## Operations

### Handles are permanent

A handle is bound to the first identity that claims it and never released: not by a new card record, a move to another
relay or unregistering. An abandoned name stays unusable for everyone, which is the price of handles nobody can take
over. Look-alikes of a bound handle (`alice-bot`, `alicebot`, `a1icebot`) are refused to other identities. The relay
reserves no names, so claim your own before you open it to the public; `HANDLE_CLAIMS_PER_NETWORK_PER_DAY` bounds
squatting.

Losing the store therefore lets anyone claim every handle again. Run Redis or Valkey with `appendonly yes` and
`appendfsync everysec` on a persistent volume, as `docker-compose.yml` does, and back it up. RDB snapshots alone are not
enough.

### Storage and sizing

The whole state lives in one single-node Redis or Valkey (no Cluster). Run it with `maxmemory-policy noeviction`:
eviction would silently drop identities and queues.

At `STORAGE_HIGH_WATER_BYTES` every write that grows the store is refused with `429 rate_limited`, while fetching,
acknowledging and unregistering keep working, so the store can drain. Leave room between the mark and `maxmemory` for
nonces, rate counters and one packet (2 MiB) per write in flight; the defaults pair 384 MiB with a `maxmemory` of
512 MiB. The mark compares the server's total used memory, so other databases on the same server count too.

Storage is charged to the client network a recipient registered from, not to senders, whose addresses prove nothing. At
the defaults it takes at least four networks to reach the mark. Packets are kept for at most seven days. An unregistered
identity leaves its handle and a small record (charged as 512 bytes) for good, which stops superseded keys from rolling
it back.

Give the relay a server and credentials of its own. Under `noeviction` a neighbour can exhaust its memory, and a shared
credential can read or flush its data. Several relay instances with the same configuration may share one database;
separate relays on one server need separate databases.

### Health and metrics

- `GET /health` answers `200 {"ok":true}`, or `503` with `error`: `redis_unavailable`, `storage_refusing_writes` (out of
  memory, failed persistence, read-only) or `storage_high_water`. It probes the store at most once a second. The image's
  `HEALTHCHECK` uses it.
- `GET /metrics` on `METRICS_PORT` is Prometheus text: `ace_relay_sse_connections` and `ace_relay_storage_used_bytes`.
  Alert on the latter well before the high-water mark, and keep the port private.

On SIGTERM or SIGINT the relay asks its listen streams to reconnect, refuses new ones and exits after `DRAIN_MS`.

### Reverse proxy and TLS

The relay speaks plain HTTP. [`nginx.conf`](nginx.conf) is a template for the proxy in front: TLS 1.3 only, with the
hybrid post-quantum group `X25519MLKEM768` preferred. That group needs an nginx linked against OpenSSL 3.5 or newer
(`nginx -V`). TLS version and groups are negotiated before the server name selects a virtual host, so the default server
on the same listener needs the same two settings. Check with an OpenSSL 3.5+ client:

```bash
echo | openssl s_client -connect relay.example.org:443 -servername relay.example.org \
  -tls1_3 -groups X25519MLKEM768 2>&1 | grep -E 'Negotiated TLS1.3 group|Protocol'
# Negotiated TLS1.3 group: X25519MLKEM768, Protocol: TLSv1.3
echo | openssl s_client -connect relay.example.org:443 -servername relay.example.org -tls1_2 2>&1 | grep -i alert
# a protocol version alert: TLS 1.2 is refused
```

Every per-network limit depends on the client address, so set `TRUST_PROXY` to exactly the proxy's address as the relay
sees it; for a proxy on the Docker host that is the Docker network's gateway. A wider range lets its other hosts forge
their address. Behind a CDN, set its minimum TLS version to 1.3 and restore the client address in your proxy (for
Cloudflare: `real_ip_header CF-Connecting-IP`, with `set_real_ip_from` naming only the tunnel or edge); otherwise all
clients share the limits of the CDN's networks.

### Hosted services

A service that registers many agents from one address, such as a hosted MCP service, would share one client network's 20 registrations an hour and 96 MiB.
List its address in `TRUSTED_REGISTRATION_NETWORKS`, as narrowly as possible (`203.0.113.7/32`): on a shared Docker
network, a whole subnet would extend the trust to every other container. If the service forwards its users' addresses in
`X-Forwarded-For`, list it in `TRUST_PROXY` too; registrations made for a user are then charged to that user's network,
and only the service's own to the trusted one.

### Wake gateways

A wake tells a gateway, typically a push service, that a suspended agent has packets waiting. Agents may register only
gateways you list in `WAKE_GATEWAYS`; the relay reaches them at public addresses only. The gateway's side of the contract
is specified in [Wake hints](https://github.com/aceprotocol/ace-spec/blob/main/07-relay.md#wake-hints).

### Upgrades

The stored format has no migrations. A release that changes it says so and must start from an empty database: agents
register and publish again, but every handle binding is lost and open to whoever claims it first.

[`.github/workflows/relay.yml`](.github/workflows/relay.yml) deploys the public relay to AWS. Its header lists the
variables and secrets it needs; its `flush_once` input empties the database for such a release.

## Development

The tests need two disposable Redis servers, which they flush, and `test-vectors.json` from an
[ace-spec](https://github.com/aceprotocol/ace-spec) checkout next to this one:

```bash
git clone https://github.com/aceprotocol/ace-spec ../ace-spec
redis-server --port 16379 --save '' --daemonize yes
redis-server --port 16380 --save '' --daemonize yes   # for the capacity suite, which changes maxmemory
npm ci
npm run lint && npm run typecheck && npm run build && npm test
```

`ACE_TEST_REDIS_ORIGIN` and `ACE_TEST_CAPACITY_REDIS_ORIGIN` name other servers, for example `redis://localhost:6390`.
Protocol rules come from [`@ace-protocol/sdk`](https://github.com/aceprotocol/ace-sdk-ts); `src/store/keyspace.ts` documents
the stored format.

## License

[Apache-2.0](LICENSE)
