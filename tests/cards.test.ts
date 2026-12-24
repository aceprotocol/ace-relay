import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { MAX_INBOX_PAGE, createCardRecord, createRegistrationRequest, documentDigest, type CardBundle } from '@ace-protocol/sdk';
import { HORIZON_BYTES } from '../src/store/identity.js';
import {
  BAD_RELAY_URLS, RELAY_URL, cardOf, createTestRelay, networkBytes, newAgent, now, packet, postCard, publish, publishCard, published, register,
  registered, resign, send, unregister, type TestRelay,
} from './helpers.js';

// Several tests generate many ML-DSA identities.
vi.setConfig({ testTimeout: 30_000 });

let relay: TestRelay;
beforeAll(async () => { relay = await createTestRelay(14); });
afterAll(async () => { await relay.close(); });

const get = (url: string) => relay.app.inject({ method: 'GET', url });
const OTHER_HOME = 'https://other.test';

describe('POST /v1/card', () => {
  it('publishes and serves a card', async () => {
    const a = await registered(relay);
    const bundle = await cardOf(a, { card: { description: 'Alice' }, contact: 'open', listed: false });
    expect((await postCard(relay, bundle)).json()).toEqual({ ok: true });
    const res = await get(`/v1/card/${a.aceId}`);
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual(bundle);
    expect((await get(`/v1/card/${(await newAgent()).aceId}`)).json().error).toBe('unknown_peer');
    expect((await get('/v1/card/not-an-id')).json().error).toBe('unknown_peer');
  });

  it('publishes and serves a card with erc8004 bindings', async () => {
    const a = await registered(relay);
    const erc8004 = [{ agentRegistry: 'eip155:1:0x8004A169FB4a3325136EB29fA0ceB6D2e539a432', agentId: '42' }];
    const bundle = await createCardRecord(a.id, { home: RELAY_URL, contact: 'closed', listed: false, erc8004 });
    expect((await postCard(relay, bundle)).json()).toEqual({ ok: true });
    expect((await get(`/v1/card/${a.aceId}`)).json().card.erc8004).toEqual(erc8004);
  });

  it('requires registration, the registered KEL and a valid record', async () => {
    const a = await newAgent();
    expect((await publishCard(relay, a)).json().error).toBe('not_registered');
    await register(relay, a);
    const bundle = await cardOf(a);
    const tampered: CardBundle = structuredClone(bundle);
    tampered.card.contact = 'open';
    expect((await postCard(relay, tampered)).json().error).toBe('invalid_authorization');
    expect((await postCard(relay, { ...bundle, extra: 1 })).json().error).toBe('invalid_authorization');
    expect((await postCard(relay, bundle)).statusCode).toBe(200);
    await a.id.delegate();
    expect((await publishCard(relay, a, { now: now() + 1 })).json().error).toBe('kel_conflict');
  });

  it('card bytes are charged to the registration network and released at unregister', async () => {
    const a = await newAgent();
    expect((await relay.app.inject({
      method: 'POST', url: '/v1/register', remoteAddress: '192.0.2.40',
      payload: await createRegistrationRequest(a.id, { audience: RELAY_URL }),
    })).statusCode).toBe(200);
    const net = 'n:192.0.2.0/24';
    const before = await networkBytes(relay, net);
    const bundle = await cardOf(a, { card: { description: 'x'.repeat(200) } });
    expect((await postCard(relay, bundle)).statusCode).toBe(200);
    const charged = (await networkBytes(relay, net)) - before;
    expect(charged).toBe(Buffer.byteLength(JSON.stringify(bundle)));
    // A republish is charged by its difference, not again.
    const next = await cardOf(a, { card: { description: 'y'.repeat(200) }, now: now() + 1 });
    expect((await postCard(relay, next)).statusCode).toBe(200);
    const nextBytes = Buffer.byteLength(JSON.stringify(next));
    expect((await networkBytes(relay, net)) - before).toBe(nextBytes);
    const held = await networkBytes(relay, net);
    expect((await unregister(relay, a, now() + 2)).statusCode).toBe(200);
    // The card's bytes are released at once (the KEL's lapse with the packet window; the horizon is charged for good).
    expect(held - (await networkBytes(relay, net))).toBe(nextBytes - HORIZON_BYTES);
  });
});

describe('ordering', () => {
  it('stale issuedAt is stale_descriptor', async () => {
    const a = await registered(relay);
    // Both after the log's last event (cardOf dates a record no earlier).
    const t = now() + 2;
    expect((await publishCard(relay, a, { now: t })).statusCode).toBe(200);
    expect((await publishCard(relay, a, { now: t - 1 })).json().error).toBe('stale_descriptor');
  });

  it('equal issuedAt different claims is stale_descriptor', async () => {
    const a = await registered(relay);
    const t = now();
    expect((await publishCard(relay, a, { now: t })).statusCode).toBe(200);
    expect((await publishCard(relay, a, { now: t, contact: 'open' })).json().error).toBe('stale_descriptor');
  });

  it('equal identical is idempotent', async () => {
    const a = await registered(relay);
    const bundle = await cardOf(a, { handle: 'idem-alice' });
    expect((await postCard(relay, bundle)).json()).toEqual({ ok: true });
    expect((await postCard(relay, bundle)).json()).toEqual({ ok: true });
    expect((await get(`/v1/card/${a.aceId}`)).json()).toEqual(bundle);
  });
});

describe('superseded KEL', () => {
  it('a record a stolen key dated ahead under the old KEL does not hold back the owner\'s record under the new KEL', async () => {
    const a = await registered(relay);
    const ahead = now() + 250;
    expect((await publishCard(relay, a, { now: ahead, contact: 'open' })).statusCode).toBe(200);
    await a.id.delegate();
    expect((await register(relay, a, now() + 1)).json().status).toBe('rotated');
    expect((await get(`/v1/card/${a.aceId}`)).json().error).toBe('unknown_peer');
    const t = now() + 3;
    expect((await publishCard(relay, a, { now: t })).json()).toEqual({ ok: true });
    const served = (await get(`/v1/card/${a.aceId}`)).json();
    expect(served.card.issuedAt).toBe(t);
    expect(served.kel).toEqual(a.id.getKel());
    // Under one KEL issuedAt still only moves forward.
    expect((await publishCard(relay, a, { now: t - 1, contact: 'open' })).json().error).toBe('stale_descriptor');
  });
});

describe('home URL', () => {
  it.each(BAD_RELAY_URLS)('refuses a record whose home is %s', async (bad) => {
    const a = await registered(relay);
    const b = await cardOf(a);
    const res = await postCard(relay, { kel: b.kel, card: await resign(a, 'card-record', { ...b.card, home: bad }) });
    expect(res.statusCode).toBe(401);
    expect(res.json().error).toBe('invalid_authorization');
    expect((await get(`/v1/card/${a.aceId}`)).json().error).toBe('unknown_peer');
  });
});

describe('handles', () => {
  it('handle resolves to card bundle', async () => {
    const a = await registered(relay);
    const bundle = await cardOf(a, { handle: 'alice' });
    expect((await postCard(relay, bundle)).statusCode).toBe(200);
    const res = await get('/v1/handles/alice');
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual(bundle);
    expect(res.json().card.handle).toBe('alice');
    expect((await get('/v1/handles/nobody-here')).json().error).toBe('unknown_peer');
    expect((await get('/v1/handles/X')).json().error).toBe('unknown_peer');
  });

  it('WebFinger answers acct:<handle>@<host> with the ACE ID and record URLs', async () => {
    const a = await registered(relay);
    expect((await publishCard(relay, a, { handle: 'finger' })).statusCode).toBe(200);
    const res = await get('/.well-known/webfinger?resource=acct:finger@RELAY.test');
    expect(res.statusCode).toBe(200);
    expect(res.headers['content-type']).toMatch(/^application\/jrd\+json(;|$)/);
    expect(res.headers['access-control-allow-origin']).toBe('*');
    expect(res.json()).toEqual({
      subject: 'acct:finger@relay.test',
      aliases: [a.aceId],
      links: [
        { rel: 'https://aceprotocol.org/rel/card', type: 'application/json', href: `${RELAY_URL}/v1/card/${a.aceId}` },
        { rel: 'https://aceprotocol.org/rel/descriptor', type: 'application/json', href: `${RELAY_URL}/v1/descriptor/${a.aceId}` },
      ],
    });
    expect((await get(`/v1/card/${a.aceId}`)).statusCode).toBe(200);
    for (const q of ['', '?resource=finger', '?resource=acct:finger', '?resource=https://relay.test/finger']) {
      expect((await get(`/.well-known/webfinger${q}`)).json().error).toBe('invalid_argument');
    }
    for (const r of ['acct:finger@other.test', 'acct:nobody-here@relay.test', 'acct:X@relay.test']) {
      expect((await get(`/.well-known/webfinger?resource=${r}`)).json().error).toBe('unknown_peer');
    }
  });

  it('handle is claimed only at home', async () => {
    const a = await registered(relay), b = await registered(relay);
    expect((await publishCard(relay, a, { home: OTHER_HOME, handle: 'roamer' })).statusCode).toBe(200);
    expect((await get('/v1/handles/roamer')).json().error).toBe('unknown_peer');
    expect((await get(`/v1/card/${a.aceId}`)).json().card.home).toBe(OTHER_HOME);
    // Nothing was bound here: another identity can claim it.
    expect((await publishCard(relay, b, { handle: 'roamer' })).statusCode).toBe(200);
    expect((await get('/v1/handles/roamer')).json().card.aceId).toBe(b.aceId);
  });

  it('handle_taken for another identity', async () => {
    const a = await registered(relay), b = await registered(relay);
    expect((await publishCard(relay, a, { handle: 'taken' })).statusCode).toBe(200);
    expect((await publishCard(relay, b, { handle: 'taken' })).json().error).toBe('handle_taken');
    expect((await get('/v1/handles/taken')).json().card.aceId).toBe(a.aceId);
    expect(await relay.redis.ttl('ace:handle:taken')).toBe(-1);
  });

  it('second handle is refused', async () => {
    const a = await registered(relay);
    expect((await publishCard(relay, a, { handle: 'second' })).statusCode).toBe(200);
    expect((await publishCard(relay, a, { handle: 'second2', now: now() + 1 })).json().error).toBe('invalid_argument');
    expect((await get('/v1/handles/second')).json().card.aceId).toBe(a.aceId);
    expect((await get('/v1/handles/second2')).json().error).toBe('unknown_peer');
    expect(await relay.redis.exists('ace:handle:second2')).toBe(0);
  });

  it('dropping the handle is refused', async () => {
    const a = await registered(relay);
    expect((await publishCard(relay, a, { handle: 'keeper' })).statusCode).toBe(200);
    expect((await publishCard(relay, a, { now: now() + 1 })).json().error).toBe('invalid_argument');
    expect((await get('/v1/handles/keeper')).json().card.handle).toBe('keeper');
  });

  it('foreign home is accepted and claims nothing', async () => {
    const a = await registered(relay), b = await registered(relay);
    expect((await publishCard(relay, a, { handle: 'mover' })).statusCode).toBe(200);
    // Another home: accepted, claims nothing here, the binding here stays.
    expect((await publishCard(relay, a, { home: OTHER_HOME, handle: 'elsewhere', now: now() + 1 })).statusCode).toBe(200);
    expect((await get('/v1/handles/mover')).json().error).toBe('unknown_peer');
    expect((await get('/v1/handles/elsewhere')).json().error).toBe('unknown_peer');
    expect(await relay.redis.get('ace:handle:mover')).toBe(a.aceId);
    expect(await relay.redis.exists('ace:handle:elsewhere')).toBe(0);
    expect((await publishCard(relay, b, { handle: 'mover', now: now() + 1 })).json().error).toBe('handle_taken');
    // Back home: only the bound handle.
    expect((await publishCard(relay, a, { handle: 'other', now: now() + 2 })).json().error).toBe('invalid_argument');
    expect((await publishCard(relay, a, { handle: 'mover', now: now() + 2 })).statusCode).toBe(200);
    expect((await get('/v1/handles/mover')).json().card.aceId).toBe(a.aceId);
  });

  it('path home carries no handle', async () => {
    // A replica on the same db whose public URL has a path: handles resolve at https://host, so a record naming it carries none.
    const PATH_URL = `${RELAY_URL}/ace`;
    const pathRelay = await createTestRelay(14, { publicRelayUrl: PATH_URL }, { flush: false });
    try {
      const a = await newAgent();
      const reg = await createRegistrationRequest(a.id, { audience: PATH_URL });
      expect((await pathRelay.app.inject({ method: 'POST', url: '/v1/register', payload: reg })).statusCode).toBe(200);
      const bundle = await cardOf(a, { home: PATH_URL });
      // Refused at the shape step, before the (now stale) signature is checked.
      const withHandle = { ...bundle, card: { ...bundle.card, handle: 'pathy' } };
      expect((await postCard(pathRelay, withHandle)).json()).toMatchObject({ error: 'invalid_authorization', message: expect.stringContaining('path') });
      expect(await relay.redis.exists('ace:handle:pathy')).toBe(0);
      expect((await postCard(pathRelay, bundle)).json()).toEqual({ ok: true });
      expect((await pathRelay.app.inject({ method: 'GET', url: `/v1/card/${a.aceId}` })).json()).toEqual(bundle);
      expect(await relay.redis.exists(`ace:handleof:${a.aceId}`)).toBe(0);
    } finally {
      await pathRelay.close();
    }
  });

  it('path relay ignores a binding from a root relay in the same db', async () => {
    // The identity claimed `rooty` at the root relay; a path replica on the same db binds no handle, so that binding
    // is no constraint there: a record naming it as home, which carries no handle, is accepted and binds nothing.
    const PATH_URL = `${RELAY_URL}/ace`;
    const pathRelay = await createTestRelay(14, { publicRelayUrl: PATH_URL }, { flush: false });
    try {
      const a = await published(relay, { contact: 'closed', handle: 'rooty' });
      expect(await relay.redis.get(`ace:handleof:${a.aceId}`)).toBe('rooty');
      const bare = await cardOf(a, { home: PATH_URL, now: now() + 1 });
      expect((await postCard(pathRelay, bare)).json()).toEqual({ ok: true });
      expect((await pathRelay.app.inject({ method: 'GET', url: `/v1/card/${a.aceId}` })).json()).toEqual(bare);
      expect(await relay.redis.get(`ace:handleof:${a.aceId}`)).toBe('rooty');
    } finally {
      await pathRelay.close();
    }
  });

  it('card goes dark after rotation until re-signed', async () => {
    const a = await published(relay, { contact: 'open', listed: true, handle: 'rotor' });
    const from = await newAgent();
    const inDirectory = async () => {
      const ids: string[] = [];
      for (let cursor: string | null = null; ;) {
        const page = (await get(`/v1/cards?limit=100${cursor ? `&cursor=${cursor}` : ''}`)).json();
        ids.push(...page.cards.map((x: any) => x.card.aceId));
        if (!(cursor = page.cursor)) return ids.includes(a.aceId);
      }
    };
    expect(await inDirectory()).toBe(true);
    await a.id.delegate();
    expect((await register(relay, a, now() + 1)).json().status).toBe('rotated');
    // A fresh descriptor under the new KEL: only the stale card stands between a stranger and the recipient now.
    expect((await publish(relay, a, { now: now() + 1 })).statusCode).toBe(200);
    expect((await send(relay, await packet(from, a))).json()).toEqual({ error: 'not_permitted', message: 'not permitted' });
    expect((await get(`/v1/card/${a.aceId}`)).json().error).toBe('unknown_peer');
    expect((await get('/v1/handles/rotor')).json().error).toBe('unknown_peer');
    expect(await inDirectory()).toBe(false);
    // Re-signed under the new KEL (set once still applies): everything is back, same handle.
    expect((await publishCard(relay, a, { contact: 'open', listed: true, now: now() + 2 })).json().error).toBe('invalid_argument');
    expect((await publishCard(relay, a, { contact: 'open', listed: true, handle: 'rotor', now: now() + 2 })).statusCode).toBe(200);
    expect((await get(`/v1/card/${a.aceId}`)).json().kel).toEqual(a.id.getKel());
    expect((await get('/v1/handles/rotor')).json().card.aceId).toBe(a.aceId);
    expect(await inDirectory()).toBe(true);
    expect((await send(relay, await packet(from, a))).json()).toEqual({ ok: true });
    // Leave the directory to the directory test.
    expect((await publishCard(relay, a, { handle: 'rotor', now: now() + 3 })).statusCode).toBe(200);
  });

  it('a handle whose skeleton another identity holds is handle_taken', async () => {
    const a = await registered(relay), b = await registered(relay), c = await registered(relay);
    expect((await publishCard(relay, a, { handle: 'skel-bot' })).statusCode).toBe(200);
    expect(await relay.redis.get('ace:handle-skeleton:skelbot')).toBe(a.aceId);
    for (const similar of ['skelbot', 'ske1bot', 'ske-l-bot', 'skel-b0t']) {
      expect((await publishCard(relay, b, { handle: similar })).json().error).toBe('handle_taken');
      expect(await relay.redis.exists(`ace:handle:${similar}`)).toBe(0);
    }
    expect(await relay.redis.exists(`ace:handleof:${b.aceId}`)).toBe(0);
    expect((await publishCard(relay, b, { handle: 'skel-bots' })).statusCode).toBe(200);
    // The skeleton key outlives unregister like the binding.
    expect((await unregister(relay, a, now() + 1)).statusCode).toBe(200);
    expect((await publishCard(relay, c, { handle: 'ske1-bot' })).json().error).toBe('handle_taken');
  });

  it('handle grammar: hyphens only between letters or digits, 3-32 characters', async () => {
    const a = await registered(relay);
    const b = await cardOf(a, { handle: 'placeholder' });
    for (const bad of ['under_score', 'trailing-', 'double--dash', '9lives', 'ab', 'x'.repeat(33)]) {
      const res = await postCard(relay, { kel: b.kel, card: await resign(a, 'card-record', { ...b.card, handle: bad }) });
      expect(res.json()).toMatchObject({ error: 'invalid_authorization', message: expect.stringContaining('handle') });
      expect((await get(`/v1/handles/${bad}`)).json().error).toBe('unknown_peer');
    }
    expect((await publishCard(relay, a, { handle: `a${'1'.repeat(31)}` })).statusCode).toBe(200);
  });

  it('handle stays bound while card is dark', async () => {
    const a = await registered(relay), b = await registered(relay);
    expect((await publishCard(relay, a, { handle: 'dark' })).statusCode).toBe(200);
    await a.id.delegate();
    expect((await register(relay, a, now() + 1)).json().status).toBe('rotated');
    expect((await get('/v1/handles/dark')).json().error).toBe('unknown_peer');
    expect((await publishCard(relay, b, { handle: 'dark' })).json().error).toBe('handle_taken');
    expect(await relay.redis.get('ace:handle:dark')).toBe(a.aceId);
  });

  it('concurrent claims: exactly one wins', async () => {
    const a = await registered(relay), b = await registered(relay);
    const [ca, cb] = await Promise.all([cardOf(a, { handle: 'race' }), cardOf(b, { handle: 'race' })]);
    const codes = (await Promise.all([postCard(relay, ca), postCard(relay, cb)])).map((r) => r.statusCode).sort();
    expect(codes).toEqual([200, 409]);
  });

  it('claim rate limit per network', async () => {
    // The relay default (8 a day per client network) on a second instance over the same db.
    const limited = await createTestRelay(14, { handleClaimsPerNetworkPerDay: 8 }, { flush: false });
    try {
      const agents = await Promise.all(Array.from({ length: 10 }, () => registered(limited)));
      for (let i = 0; i < 8; i++) expect((await publishCard(limited, agents[i], { handle: `claim-${i}` }, '203.0.113.9')).statusCode).toBe(200);
      // An unchanged handle is no new claim.
      expect((await publishCard(limited, agents[0], { handle: 'claim-0', now: now() + 1 }, '203.0.113.9')).statusCode).toBe(200);
      // Nor is a record without one.
      expect((await publishCard(limited, agents[9], {}, '203.0.113.10')).statusCode).toBe(200);
      const refused = await publishCard(limited, agents[8], { handle: 'claim-8' }, '203.0.113.11');
      expect(refused.statusCode).toBe(429);
      expect(refused.json().error).toBe('rate_limited');
      expect(Number(refused.headers['retry-after'])).toBeGreaterThan(0);
      expect(await limited.redis.exists('ace:handle:claim-8')).toBe(0);
      expect((await get(`/v1/card/${agents[8].aceId}`)).json().error).toBe('unknown_peer');
      // Another network still claims.
      expect((await publishCard(limited, agents[8], { handle: 'claim-8' }, '198.51.100.9')).statusCode).toBe(200);
    } finally {
      await limited.close();
    }
  });

  it('unregister keeps the handle bound', async () => {
    const a = await registered(relay), b = await registered(relay);
    expect((await publishCard(relay, a, { handle: 'leaver' })).statusCode).toBe(200);
    expect((await unregister(relay, a)).statusCode).toBe(200);
    expect((await get('/v1/handles/leaver')).json().error).toBe('unknown_peer');
    expect((await get(`/v1/card/${a.aceId}`)).json().error).toBe('unknown_peer');
    expect(await relay.redis.hget(`ace:card:${a.aceId}`, 'json')).toBeNull();
    expect(await relay.redis.get('ace:handle:leaver')).toBe(a.aceId);
    expect(await relay.redis.ttl('ace:handle:leaver')).toBe(-1);
    expect((await publishCard(relay, b, { handle: 'leaver' })).json().error).toBe('handle_taken');
    // Re-registered, the identity still holds exactly that handle.
    expect((await register(relay, a, now() + 2)).statusCode).toBe(200);
    expect((await publishCard(relay, a, { now: now() + 3 })).json().error).toBe('invalid_argument');
    expect((await publishCard(relay, a, { handle: 'leaver', now: now() + 3 })).statusCode).toBe(200);
    expect((await get('/v1/handles/leaver')).json().card.aceId).toBe(a.aceId);
  });

  it('a deleted record cannot be replayed over a newer one', async () => {
    const a = await registered(relay);
    const t = now();
    const older = await cardOf(a, { now: t });
    expect((await postCard(relay, older)).statusCode).toBe(200);
    const newer = await cardOf(a, { now: t + 1, contact: 'open' });
    expect((await postCard(relay, newer)).statusCode).toBe(200);
    expect((await unregister(relay, a, t + 2)).statusCode).toBe(200);
    expect((await register(relay, a, t + 3)).statusCode).toBe(200);
    expect((await postCard(relay, older)).json().error).toBe('stale_descriptor');
    expect((await postCard(relay, newer)).statusCode).toBe(200);
    expect(await relay.redis.hget(`ace:card:${a.aceId}`, 'digest')).toBe(documentDigest(newer.card));
  });
});

describe('lookups and directory', () => {
  it('descriptor is public regardless', async () => {
    const a = await published(relay);
    expect((await get(`/v1/descriptor/${a.aceId}`)).json().descriptor.aceId).toBe(a.aceId);
    const closed = await published(relay, { contact: 'closed', listed: false });
    expect((await get(`/v1/descriptor/${closed.aceId}`)).statusCode).toBe(200);
    expect((await get('/v1/descriptor/not-an-id')).statusCode).toBe(404);
    await relay.redis.hset(`ace:descriptor:${a.aceId}`, 'expiresAt', String(now() - 1));
    expect((await get(`/v1/descriptor/${a.aceId}`)).json().error).toBe('unknown_peer');
  });

  it('descriptors are looked up by GET only: there is no resolve route', async () => {
    const res = await relay.app.inject({ method: 'POST', url: '/v1/descriptor/resolve', payload: { aceId: 'x', permit: {} } });
    expect(res.statusCode).toBe(404);
    expect(res.json()).toEqual({ error: 'not_found' });
  });

  it('directory lists only listed', async () => {
    // Earlier tests in this suite list nobody; a listed identity without a descriptor is not listed either.
    const agents: string[] = [];
    for (let i = 0; i < 6; i++) {
      const a = await published(relay, { listed: i < 4 || i === 5, contact: 'closed' });
      if (i < 4) agents.push(a.aceId);
      if (i === 5) await relay.redis.hset(`ace:descriptor:${a.aceId}`, 'expiresAt', String(now() - 1));
    }
    const noDescriptor = await registered(relay);
    expect((await publishCard(relay, noDescriptor, { listed: true })).statusCode).toBe(200);
    agents.sort();
    const ids = (page: any) => page.cards.map((x: CardBundle) => x.card.aceId);
    const page1 = (await get('/v1/cards?limit=3')).json();
    expect(ids(page1)).toEqual(agents.slice(0, 3));
    expect(page1.cards[0]).toEqual((await get(`/v1/card/${agents[0]}`)).json());
    expect(page1.cursor).toBe(agents[2]);
    const page2 = (await get(`/v1/cards?limit=3&cursor=${page1.cursor}`)).json();
    expect(ids(page2)).toEqual(agents.slice(3));
    expect(page2.cursor).toBeNull();
    expect(ids((await get('/v1/cards?profile=ace:text:1')).json())).toHaveLength(4);
    expect((await get('/v1/cards?profile=ace:commerce:1')).json()).toEqual({ cards: [], cursor: null });
    expect((await get('/v1/cards?limit=0')).json().error).toBe('invalid_argument');
    expect((await get(`/v1/cards?limit=${MAX_INBOX_PAGE + 1}`)).json().error).toBe('invalid_argument');
    expect((await get('/v1/cards?cursor=x')).json().error).toBe('invalid_argument');
    for (const tag of ['UPPER', 'a_b', 'x'.repeat(33), '']) {
      const res = await get(`/v1/cards?tag=${tag}`);
      expect([res.statusCode, res.json().error]).toEqual([400, 'invalid_argument']);
    }
    expect((await get('/v1/descriptors')).statusCode).toBe(404);
    // Unlisting removes the entry.
    const [first] = agents;
    const self = (await get(`/v1/card/${first}`)).json() as CardBundle;
    expect(self.card.listed).toBe(true);
    expect(await relay.redis.zscore('ace:descriptors', first)).not.toBeNull();
  });

  it('a page that examined only unservable entries is empty and its cursor goes on', async () => {
    const a = await published(relay, { listed: true });
    const dead = Array.from({ length: 1000 }, (_, i) => `ace:sha256:${i.toString(16).padStart(64, '0')}`);
    await relay.redis.zadd('ace:descriptors', ...dead.flatMap((id) => [0, id]));
    try {
      const first = (await get('/v1/cards')).json();
      expect(first).toEqual({ cards: [], cursor: dead.at(-1) });
      const next = (await get(`/v1/cards?cursor=${first.cursor}`)).json();
      expect(next.cards.map((x: CardBundle) => x.card.aceId)).toContain(a.aceId);
      expect(next.cursor).toBeNull();
    } finally {
      await relay.redis.zrem('ace:descriptors', ...dead, a.aceId);
    }
  });

  it('unlisting and unregister leave the directory', async () => {
    const a = await published(relay, { listed: true });
    expect(await relay.redis.zscore('ace:descriptors', a.aceId)).not.toBeNull();
    expect((await publishCard(relay, a, { listed: false, now: now() + 1 })).statusCode).toBe(200);
    expect(await relay.redis.zscore('ace:descriptors', a.aceId)).toBeNull();
    expect((await publishCard(relay, a, { listed: true, now: now() + 2 })).statusCode).toBe(200);
    expect((await unregister(relay, a, now() + 3)).statusCode).toBe(200);
    expect(await relay.redis.zscore('ace:descriptors', a.aceId)).toBeNull();
  });

  it('tag filter reads a per-tag index that follows the record', async () => {
    const tagged = async (tag: string) => (await get(`/v1/cards?tag=${tag}`)).json().cards.map((x: CardBundle) => x.card.aceId);
    const a = await published(relay, { listed: true });
    const b = await published(relay, { listed: true });
    expect((await publishCard(relay, a, { listed: true, card: { tags: ['tg-red', 'tg-blue'] }, now: now() + 1 })).statusCode).toBe(200);
    expect((await publishCard(relay, b, { listed: true, card: { tags: ['tg-red'] }, now: now() + 1 })).statusCode).toBe(200);
    expect(await tagged('tg-red')).toEqual([a.aceId, b.aceId].sort());
    expect(await tagged('tg-blue')).toEqual([a.aceId]);
    expect(await tagged('tg-none')).toEqual([]);
    expect((await get(`/v1/cards?tag=tg-red&profile=ace:commerce:1`)).json().cards).toEqual([]);
    // A tag change moves the entries; unlisting, a move to another home and unregister remove them.
    expect((await publishCard(relay, a, { listed: true, card: { tags: ['tg-blue', 'tg-green'] }, now: now() + 2 })).statusCode).toBe(200);
    expect(await tagged('tg-red')).toEqual([b.aceId]);
    expect(await tagged('tg-green')).toEqual([a.aceId]);
    expect((await publishCard(relay, a, { listed: false, card: { tags: ['tg-blue', 'tg-green'] }, now: now() + 3 })).statusCode).toBe(200);
    expect(await tagged('tg-blue')).toEqual([]);
    expect(await relay.redis.exists('ace:directory-tag:tg-blue')).toBe(0);
    expect((await publishCard(relay, a, { listed: true, card: { tags: ['tg-blue'] }, now: now() + 4 })).statusCode).toBe(200);
    expect(await tagged('tg-blue')).toEqual([a.aceId]);
    expect((await publishCard(relay, a, { home: OTHER_HOME, listed: true, card: { tags: ['tg-blue'] }, now: now() + 5 })).statusCode).toBe(200);
    expect(await tagged('tg-blue')).toEqual([]);
    expect((await unregister(relay, b, now() + 2)).statusCode).toBe(200);
    expect(await tagged('tg-red')).toEqual([]);
    expect(await relay.redis.exists('ace:directory-tag:tg-red')).toBe(0);
    // A record under a superseded KEL is absent from tag results too.
    const c = await published(relay, { listed: true });
    expect((await publishCard(relay, c, { listed: true, card: { tags: ['tg-rot'] }, now: now() + 1 })).statusCode).toBe(200);
    expect(await tagged('tg-rot')).toEqual([c.aceId]);
    await c.id.delegate();
    expect((await register(relay, c, now() + 2)).json().status).toBe('rotated');
    expect(await tagged('tg-rot')).toEqual([]);
    // Leave the directory to the directory test.
    await unregister(relay, c, now() + 3);
    await publishCard(relay, a, { home: OTHER_HOME, now: now() + 6 });
  });

  it('tag index bytes are charged with the record and released at unregister', async () => {
    const a = await newAgent();
    expect((await relay.app.inject({
      method: 'POST', url: '/v1/register', remoteAddress: '192.0.2.41',
      payload: await createRegistrationRequest(a.id, { audience: RELAY_URL }),
    })).statusCode).toBe(200);
    expect((await publish(relay, a)).statusCode).toBe(200);
    const net = 'n:192.0.2.0/24';
    const before = await networkBytes(relay, net);
    const bundle = await cardOf(a, { listed: true, card: { tags: ['tb-one', 'tb-three'] } });
    expect((await postCard(relay, bundle)).statusCode).toBe(200);
    const index = 2 * a.aceId.length + 'tb-one'.length + 'tb-three'.length;
    expect((await networkBytes(relay, net)) - before).toBe(Buffer.byteLength(JSON.stringify(bundle)) + index);
    // Unlisted, the record keeps no index entries and is charged its json alone.
    const unlisted = await cardOf(a, { listed: false, card: { tags: ['tb-one', 'tb-three'] }, now: now() + 1 });
    expect((await postCard(relay, unlisted)).statusCode).toBe(200);
    expect((await networkBytes(relay, net)) - before).toBe(Buffer.byteLength(JSON.stringify(unlisted)));
    const last = await cardOf(a, { listed: true, card: { tags: ['tb-one'] }, now: now() + 2 });
    expect((await postCard(relay, last)).statusCode).toBe(200);
    const cardBytes = Buffer.byteLength(JSON.stringify(last)) + a.aceId.length + 'tb-one'.length;
    expect(Number(await relay.redis.hget(`ace:card:${a.aceId}`, 'jb'))).toBe(cardBytes);
    const descriptorBytes = Number(await relay.redis.hget(`ace:descriptor:${a.aceId}`, 'jb'));
    const held = await networkBytes(relay, net);
    expect((await unregister(relay, a, now() + 3)).statusCode).toBe(200);
    expect(await relay.redis.exists('ace:directory-tag:tb-one')).toBe(0);
    expect(held - (await networkBytes(relay, net))).toBe(descriptorBytes + cardBytes - HORIZON_BYTES);
  });
});

describe('send without a permit', () => {
  it('stranger send needs open card', async () => {
    const from = await newAgent();
    const none = await published(relay);
    const closed = await published(relay, { contact: 'closed' });
    const open = await published(relay, { contact: 'open' });
    const openNoDescriptor = await registered(relay);
    expect((await publishCard(relay, openNoDescriptor, { contact: 'open' })).statusCode).toBe(200);
    for (const to of [none, closed]) {
      expect((await send(relay, await packet(from, to))).json()).toEqual({ error: 'not_permitted', message: 'not permitted' });
    }
    expect((await send(relay, await packet(from, open))).json()).toEqual({ ok: true });
    // The packet is addressed with a prekey from the agent's vault; the relay needs an unexpired descriptor too.
    await publish(relay, openNoDescriptor);
    await relay.redis.hset(`ace:descriptor:${openNoDescriptor.aceId}`, 'expiresAt', String(now() - 1));
    expect((await send(relay, await packet(from, openNoDescriptor))).json().error).toBe('not_permitted');
  });
});

describe('directory default page', () => {
  it('returns MAX_INBOX_PAGE cards and a cursor when no limit is given', async () => {
    expect(MAX_INBOX_PAGE).toBe(100);
    // A tag of its own keeps this page apart from every other listed agent in the suite.
    const card = { tags: ['default-page'] };
    await Promise.all(Array.from({ length: MAX_INBOX_PAGE + 1 }, () => published(relay, { listed: true, contact: 'closed', card })));
    const page = (await get('/v1/cards?tag=default-page')).json();
    expect(page.cards).toHaveLength(MAX_INBOX_PAGE);
    expect(page.cursor).toBe(page.cards.at(-1).card.aceId);
    expect((await get(`/v1/cards?tag=default-page&cursor=${page.cursor}`)).json().cards).toHaveLength(1);
  });
});
