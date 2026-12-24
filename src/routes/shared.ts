import type { FastifyRequest } from 'fastify';
import {
  ACEError, fromBase64, networkKey, parseAuthHeaders, parseIp, toBase64, verifyAuthHeaders, verifyKel, verifyPermit, type KelState,
  type RelayAuthRequest, type Signer,
} from '@ace-protocol/sdk';
import type { IdentityStore, StoredHistory, StoredIdentity } from '../store/identity.js';
import type { RateLimiter } from '../store/rate-limit.js';
import type { ReplayStore } from '../store/replay.js';
import type { RelayConfig } from '../config.js';
import { RelayError, StorageError, relayBusy, sdk } from '../errors.js';

export interface RouteDeps {
  identityStore: IdentityStore;
  rateLimiter: RateLimiter;
  replayStore: ReplayStore;
  config: RelayConfig;
  /** Unix seconds. */
  clock: () => number;
}

/**
 * The identity's current signing delegation, as registration derived it from the verified log. The log itself is not
 * read, so a request costs the same whatever its size.
 */
function signerState(identity: StoredIdentity): Signer {
  const { aceId, seq, delegatedAt, notAfter } = identity;
  return { aceId, signing: { scheme: 'ml-dsa-65', publicKey: fromBase64(identity.signingPublicKey), seq, delegatedAt, notAfter } };
}

/** The verified state of a stored identity's log. A stored log that fails or disagrees with its record is corruption. */
export function registeredState(identity: StoredHistory, now: number): KelState {
  let state: KelState;
  try {
    state = verifyKel(identity.kel, now);
  } catch (e) {
    throw new StorageError(`stored log of ${identity.aceId} does not verify: ${e instanceof Error ? e.message : String(e)}`);
  }
  const s = state.signing;
  if (state.aceId !== identity.aceId || state.lastHash !== identity.lastHash || s === null || s.seq !== identity.seq || s.scheme !== 'ml-dsa-65'
    || toBase64(s.publicKey) !== identity.signingPublicKey || s.notAfter !== identity.notAfter || s.delegatedAt !== identity.delegatedAt) {
    throw new StorageError(`stored identity ${identity.aceId} disagrees with its log`);
  }
  return state;
}

/**
 * The subject of a permit `identity` issued (to `from`, when given), or null on any permit failure: callers answer
 * every null alike, so a refusal never reveals why the permit failed.
 */
export function permittedSubject(identity: StoredIdentity, permit: unknown, from: string | undefined, now: number): string | null {
  try {
    return verifyPermit(permit, signerState(identity), from, now).subject;
  } catch (e) {
    if (e instanceof ACEError) return null;
    throw e;
  }
}

/** Throws `rate_limited` over the limit, and also when the store has no room for the counter. */
export async function enforceRate(rateLimiter: RateLimiter, bucket: string, limit: number, windowSeconds: number,
  keyedOn: 'network' | 'identity'): Promise<void> {
  const rl = await rateLimiter.check(bucket, limit, windowSeconds, keyedOn === 'network');
  if ('full' in rl) throw relayBusy();
  if (!rl.allowed) throw new RelayError('rate_limited', undefined, rl.retryAfter);
}

/** `networkKey` of the client address; one that is not an IP literal is `invalid_argument` (400), never a 500. */
const keyOf = (req: FastifyRequest, o?: { v4Prefix: number; v6Prefix: number }): string => sdk(() => networkKey(req.ip, o));

/** The protocol's constants, which the SDK does not export. */
const CLIENT_NETWORK_PREFIX_IPV4 = 24;
const CLIENT_NETWORK_PREFIX_IPV6 = 56;

/**
 * The key of the request limit and of directory reads: the single IPv4 address, since unrelated actors often share a
 * /24, but the whole IPv6 /56, commonly one site's allocation, since a finer key would multiply its limits.
 */
export const clientOf = (req: FastifyRequest): string => keyOf(req, { v4Prefix: 32, v6Prefix: CLIENT_NETWORK_PREFIX_IPV6 });

/** The client network: the key of registration, publication, handle claims and stranger sends. */
export const networkOf = (req: FastifyRequest): string =>
  keyOf(req, { v4Prefix: CLIENT_NETWORK_PREFIX_IPV4, v6Prefix: CLIENT_NETWORK_PREFIX_IPV6 });

/**
 * The network a registration's storage is attributed to: `t:<cidr>` for a trusted registration network, otherwise
 * `n:<client network>`.
 */
export function registrationNetworkOf(req: FastifyRequest, config: RelayConfig): string {
  const ip = parseIp(req.ip);
  if (ip === null) throw new RelayError('invalid_argument', 'client address is not an IP literal');
  // IPv4-mapped IPv6 is judged as its IPv4 address.
  const [address, family] = ip.family === 4 ? [ip.bytes.join('.'), 'ipv4' as const] : [req.ip, 'ipv6' as const];
  for (const { cidr, list } of config.trustedRegistrationNetworks) if (list.check(address, family)) return `t:${cidr}`;
  return `n:${networkOf(req)}`;
}

export async function enforceRegistrationRate(deps: Pick<RouteDeps, 'rateLimiter' | 'config'>, req: FastifyRequest, route: 'register' | 'descriptor' | 'card'): Promise<void> {
  const network = registrationNetworkOf(req, deps.config);
  const { trustedRegisterRateLimit, registerRateLimit, publishRateLimit } = deps.config;
  const limit = network.startsWith('t:') ? trustedRegisterRateLimit : route === 'register' ? registerRateLimit : publishRateLimit;
  await enforceRate(deps.rateLimiter, `${route}:${network}`, limit, 3600, 'network');
}

export async function checkIpRate(deps: Pick<RouteDeps, 'rateLimiter' | 'config'>, req: FastifyRequest): Promise<void> {
  await enforceRate(deps.rateLimiter, `ip:${clientOf(req)}`, deps.config.ipRateLimit, 60, 'network');
}

/** Requests that free memory, or are needed to: their nonce may use the full-store reserve. */
const drains = (r: RelayAuthRequest): boolean =>
  r.action === 'inbox' || r.action === 'inbox-ack' || r.action === 'unregister' || (r.action === 'block' && !r.blocked)
  || (r.action === 'wake' && r.gateway === undefined);

/** The nonce is consumed last: a failed check consumes none, so nobody can burn or store nonces without a valid signature. */
export async function authenticate(deps: RouteDeps, req: FastifyRequest, authReq: RelayAuthRequest): Promise<{ identity: StoredIdentity; timestamp: number }> {
  const auth = sdk(() => parseAuthHeaders(req.headers));
  const identity = await deps.identityStore.read(auth.aceId);
  if (!identity) throw new RelayError('not_registered');
  const now = deps.clock();
  sdk(() => verifyAuthHeaders(auth, authReq, signerState(identity), { audience: deps.config.publicRelayUrl, clock: () => now }));
  const nonce = await deps.replayStore.consume(auth.aceId, auth.nonce, drains(authReq));
  if (nonce === 'replay') throw new RelayError('replay');
  if (nonce === 'full') throw relayBusy();
  return { identity, timestamp: auth.timestamp };
}
