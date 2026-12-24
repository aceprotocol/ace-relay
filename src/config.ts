import { readFileSync, statSync } from 'node:fs';
import { BlockList, isIP } from 'node:net';
import { MAX_PACKET_BYTES, isCanonicalRelayUrl, normalizeRelayUrl } from '@ace-protocol/sdk';

/** The protocol's constant, which the SDK does not export. */
const HANDLE_CLAIMS_PER_NETWORK_PER_DAY = 8;

/** Request body limit of the routes that set none of their own. */
export const BODY_LIMIT_BYTES = 64 * 1024;

/**
 * Most output one listen stream may have buffered in user space: one frame of the largest packet plus slack. A frame
 * that would exceed it closes the stream as a slow consumer.
 */
export const SSE_MAX_BUFFERED_BYTES = MAX_PACKET_BYTES + 64 * 1024;

export interface TrustedNetwork {
  /** Also the key its registrations are attributed to. */
  cidr: string;
  list: BlockList;
}

export interface RelayConfig {
  port: number;
  metricsPort: number;
  /** The canonical public URL: the authentication audience, the route descriptors list, the handle authority. */
  publicRelayUrl: string;
  redisUrl: string;
  /**
   * How req.ip, the key of every network limit, is derived: false uses the socket peer; an IP/CIDR list takes
   * X-Forwarded-For from those proxies; true takes it from anyone (development only).
   */
  trustProxy: boolean | string;

  /** Requests per minute per IPv4 address or IPv6 client network (/56), over all /v1 routes and WebFinger. */
  ipRateLimit: number;
  /** Registrations per hour per untrusted client network: each may add an identity whose bytes are kept for good. */
  registerRateLimit: number;
  /** Descriptor publications, and separately card publications, per hour per untrusted client network. */
  publishRateLimit: number;
  /** Registrations (and separately descriptor and card publications) per hour from one trusted registration network. */
  trustedRegisterRateLimit: number;
  /** Directory reads per minute per IPv4 address or IPv6 client network. */
  discoverRateLimit: number;
  /** Permitted sends per minute per (recipient, sender). */
  sendRateLimit: number;
  /** Stranger (permit-less) sends per hour per client network. */
  strangerIpRateLimit: number;
  /** Stranger sends per hour per recipient. */
  strangerRecipientRateLimit: number;
  handleClaimsPerNetworkPerDay: number;

  /** Bounds of one recipient's queue of permitted packets. */
  maxInboxEntries: number;
  maxInboxBytes: number;
  /** One sender's share of a recipient's queue. Never a relay-wide bound: `from` is unauthenticated. */
  maxInboxSenderBytes: number;
  /**
   * The store's total used memory (all relay data plus server overhead) at which every growing write is refused with
   * 429 and /health turns 503. Below the store's maxmemory, so that nonces, rate counters and freeing paths still fit.
   */
  storageHighWaterBytes: number;
  /** Byte budget of one client network: everything stored for the identities registered from it, queued packets included. */
  registrationNetworkBytes: number;
  /** Known registration egress, e.g. of a hosted service: each listed network gets the larger budget and rate limit. */
  trustedRegistrationNetworks: TrustedNetwork[];
  trustedRegistrationNetworkBytes: number;

  ssePerIdentity: number;
  globalSseLimit: number;
  heartbeatIntervalMs: number;
  drainMs: number;
  sseCatchupLimit: number;
  /** A listen stream whose buffered output does not drain within this many ms is destroyed. */
  sseWriteTimeoutMs: number;
  /**
   * Most output all listen streams together may have buffered: a frame that would exceed it closes its stream (the
   * client resumes from its last event id).
   */
  sseBufferBytes: number;

  /** The gateways a wake registration may name, compared exactly. Empty: the relay offers no wake hints. */
  wakeGateways: string[];
  /** Least interval between two wakes of one identity; a wake due sooner is deferred, never dropped. */
  wakeMinIntervalSeconds: number;
  /** Bound of one wake request: DNS, connect and response. */
  wakeTimeoutMs: number;
}

export function parseCidrs(list: readonly string[]): TrustedNetwork[] {
  return list.map((cidr) => {
    const m = /^([^/]+)\/(\d{1,3})$/.exec(cidr);
    const family = m ? isIP(m[1]) : 0;
    const prefix = m ? Number(m[2]) : -1;
    if (!m || family === 0 || prefix > (family === 4 ? 32 : 128)) throw new Error(`TRUSTED_REGISTRATION_NETWORKS: ${cidr} is not an address/prefix CIDR`);
    const matcher = new BlockList();
    matcher.addSubnet(m[1], prefix, family === 4 ? 'ipv4' : 'ipv6');
    return { cidr, list: matcher };
  });
}

function envList(key: string): string[] {
  return (process.env[key] ?? '').split(',').map((x) => x.trim()).filter((x) => x !== '');
}

function envInt(key: string, fallback: number): number {
  const v = process.env[key];
  const t = v?.trim();
  if (t === undefined || t === '') return fallback;
  const n = Number(t);
  if (!/^[0-9]+$/.test(t) || !Number.isSafeInteger(n)) throw new Error(`${key}=${v}: expected a non-negative integer`);
  return n;
}

/** Errors must never include the file's content. */
function readSecretFile(key: string, file: string): string {
  let mode: number;
  let text: string;
  try {
    mode = statSync(file).mode;
    text = readFileSync(file, 'utf8');
  } catch (e) {
    throw new Error(`${key}=${file}: cannot read (${(e as NodeJS.ErrnoException).code ?? 'error'})`);
  }
  if (process.platform !== 'win32' && (mode & 0o077) !== 0) {
    throw new Error(`${key}=${file}: mode ${(mode & 0o777).toString(8).padStart(4, '0')} is group/world-accessible; chmod 0400 (or 0600) it`);
  }
  return text.trim();
}

function envRedisUrl(production: boolean): string {
  const file = process.env.REDIS_URL_FILE?.trim();
  const inline = process.env.REDIS_URL?.trim();
  if (file && inline) throw new Error('set either REDIS_URL_FILE or REDIS_URL, not both');
  if (!file && !inline && production) throw new Error('REDIS_URL_FILE or REDIS_URL is required in production');
  if (!file) return inline || 'redis://localhost:6379';
  const url = readSecretFile('REDIS_URL_FILE', file);
  if (!/^rediss?:\/\/\S+$/.test(url)) throw new Error(`REDIS_URL_FILE=${file}: expected a redis:// or rediss:// URL`);
  return url;
}

function envTrustProxy(): boolean | string {
  const t = process.env.TRUST_PROXY?.trim();
  if (!t) return false;
  if (t === 'true') return true;
  if (t === 'false') return false;
  if (/^\d+$/.test(t)) {
    throw new Error(`TRUST_PROXY=${t}: hop counts are not supported — set the proxy/gateway address(es) (e.g. "loopback,172.30.0.1": the Docker gateway the host proxy connects from)`);
  }
  return t;
}

function envPublicRelayUrl(): string {
  const v = process.env.PUBLIC_RELAY_URL?.trim();
  if (!v) throw new Error('PUBLIC_RELAY_URL is required: it is the authentication audience');
  const canonical = normalizeRelayUrl(v);
  if (canonical !== v) throw new Error(`PUBLIC_RELAY_URL=${v}: not canonical; use ${canonical}`);
  return canonical;
}

export function validateConfig(c: RelayConfig, production = process.env.NODE_ENV === 'production'): RelayConfig {
  if (!isCanonicalRelayUrl(c.publicRelayUrl, { allowLoopback: !production })) {
    throw new Error(`PUBLIC_RELAY_URL=${c.publicRelayUrl}: must be a canonical https URL${production ? '' : ' or a loopback http URL'}`);
  }
  // Trusting every peer's X-Forwarded-For lets any client choose the address every IP limit keys on.
  if (production && c.trustProxy === true) throw new Error('TRUST_PROXY=true trusts every peer in production; list the proxy addresses');
  for (const [name, value] of [
    ['MAX_INBOX_BYTES', c.maxInboxBytes],
    ['MAX_INBOX_SENDER_BYTES', c.maxInboxSenderBytes],
    ['REGISTRATION_NETWORK_BYTES', c.registrationNetworkBytes],
    ['TRUSTED_REGISTRATION_NETWORK_BYTES', c.trustedRegistrationNetworkBytes],
    ['STORAGE_HIGH_WATER_BYTES', c.storageHighWaterBytes],
  ] as const) {
    if (value < MAX_PACKET_BYTES) throw new Error(`${name} must be at least MAX_PACKET_BYTES (${MAX_PACKET_BYTES})`);
  }
  if (c.sseBufferBytes < SSE_MAX_BUFFERED_BYTES) throw new Error(`SSE_BUFFER_BYTES must be at least ${SSE_MAX_BUFFERED_BYTES} (one listen stream's bound)`);
  for (const [name, value] of [
    ['MAX_INBOX_ENTRIES', c.maxInboxEntries],
    ['SSE_PER_IDENTITY', c.ssePerIdentity],
    ['SSE_CATCHUP_LIMIT', c.sseCatchupLimit],
    ['SSE_WRITE_TIMEOUT_MS', c.sseWriteTimeoutMs],
    ['HEARTBEAT_INTERVAL_MS', c.heartbeatIntervalMs],
    ['WAKE_TIMEOUT_MS', c.wakeTimeoutMs],
  ] as const) {
    if (value < 1) throw new Error(`${name}=${value}: must be at least 1`);
  }
  for (const g of c.wakeGateways) {
    if (g === '*') throw new Error('WAKE_GATEWAYS: list the accepted gateways; \'*\' (any gateway) is not supported');
    if (!isCanonicalRelayUrl(g, { allowLoopback: false })) throw new Error(`WAKE_GATEWAYS: ${g} must be a canonical https URL`);
  }
  return c;
}

export function acceptsGateway(c: RelayConfig, gateway: string): boolean {
  return c.wakeGateways.includes(gateway);
}

export function loadConfig(production = process.env.NODE_ENV === 'production'): RelayConfig {
  return validateConfig({
    port: envInt('PORT', 3000),
    metricsPort: envInt('METRICS_PORT', 9090),
    publicRelayUrl: envPublicRelayUrl(),
    redisUrl: envRedisUrl(production),
    trustProxy: envTrustProxy(),

    ipRateLimit: envInt('IP_RATE_LIMIT', 600),
    registerRateLimit: envInt('REGISTER_RATE_LIMIT', 20),
    publishRateLimit: envInt('PUBLISH_RATE_LIMIT', 100),
    trustedRegisterRateLimit: envInt('TRUSTED_REGISTER_RATE_LIMIT', 2000),
    discoverRateLimit: envInt('DISCOVER_RATE_LIMIT', 30),
    sendRateLimit: envInt('SEND_RATE_LIMIT', 120),
    strangerIpRateLimit: envInt('STRANGER_IP_RATE_LIMIT', 30),
    strangerRecipientRateLimit: envInt('STRANGER_RECIPIENT_RATE_LIMIT', 60),
    handleClaimsPerNetworkPerDay: envInt('HANDLE_CLAIMS_PER_NETWORK_PER_DAY', HANDLE_CLAIMS_PER_NETWORK_PER_DAY),

    maxInboxEntries: envInt('MAX_INBOX_ENTRIES', 10_000),
    maxInboxBytes: envInt('MAX_INBOX_BYTES', 24 * 1024 * 1024),
    maxInboxSenderBytes: envInt('MAX_INBOX_SENDER_BYTES', 8 * 1024 * 1024),
    storageHighWaterBytes: envInt('STORAGE_HIGH_WATER_BYTES', 384 * 1024 * 1024),
    registrationNetworkBytes: envInt('REGISTRATION_NETWORK_BYTES', 96 * 1024 * 1024),
    trustedRegistrationNetworks: parseCidrs(envList('TRUSTED_REGISTRATION_NETWORKS')),
    trustedRegistrationNetworkBytes: envInt('TRUSTED_REGISTRATION_NETWORK_BYTES', 256 * 1024 * 1024),

    ssePerIdentity: envInt('SSE_PER_IDENTITY', 3),
    globalSseLimit: envInt('GLOBAL_SSE_LIMIT', 10_000),
    heartbeatIntervalMs: envInt('HEARTBEAT_INTERVAL_MS', 25_000),
    drainMs: envInt('DRAIN_MS', 10_000),
    sseCatchupLimit: envInt('SSE_CATCHUP_LIMIT', 200),
    sseWriteTimeoutMs: envInt('SSE_WRITE_TIMEOUT_MS', 30_000),
    sseBufferBytes: envInt('SSE_BUFFER_BYTES', 256 * 1024 * 1024),

    wakeGateways: envList('WAKE_GATEWAYS'),
    wakeMinIntervalSeconds: envInt('WAKE_MIN_INTERVAL_SECONDS', 30),
    wakeTimeoutMs: envInt('WAKE_TIMEOUT_MS', 5_000),
  }, production);
}
