import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { MAX_SEND_BODY_BYTES, STRANGER_ALLOWANCE, STRANGER_NETWORK_ALLOWANCE, checkPacketTime, decodePacket, sha256Hex } from '@ace-protocol/sdk';
import type { MessageStore } from '../store/messages.js';
import type { BlockStore } from '../store/blocks.js';
import type { DescriptorStore } from '../store/descriptors.js';
import type { CardStore } from '../store/cards.js';
import { BUSY_RETRY_SECONDS, RelayError, relayBusy, sdk } from '../errors.js';
import { enforceRate, networkOf, permittedSubject, type RouteDeps } from './shared.js';

interface SendDeps extends RouteDeps {
  messageStore: MessageStore;
  blocks: BlockStore;
  descriptors: DescriptorStore;
  cards: CardStore;
  sseRegistry: { notify(aceId: string): Promise<number> };
  /** Present when the relay offers wake hints. */
  dispatcher?: { queued(aceId: string): void };
}

/** The one answer to every refused admission, so a caller cannot enumerate agents, contact settings or block lists. */
const notPermitted = (): RelayError => new RelayError('not_permitted', 'not permitted');

const sendSchema = {
  body: {
    type: 'object',
    additionalProperties: false,
    required: ['packet'],
    properties: { packet: {}, permit: {} },
  },
} as const;

/**
 * The relay does not verify the packet signature, so `from` is unauthenticated: nothing relay-wide may key on it, only
 * a permit the recipient signed for `from` or one recipient's stranger allowance.
 */
export async function sendRoutes(app: FastifyInstance, deps: SendDeps): Promise<void> {
  const { identityStore, messageStore, blocks, descriptors, cards, rateLimiter, config, clock } = deps;
  const full = (message?: string) => new RelayError('recipient_inbox_full', message, BUSY_RETRY_SECONDS);
  const strangerNetworkRateLimit = Math.max(1, Math.floor(config.strangerRecipientRateLimit * STRANGER_NETWORK_ALLOWANCE / STRANGER_ALLOWANCE));

  app.post('/v1/send', { bodyLimit: MAX_SEND_BODY_BYTES, schema: sendSchema }, async (req: FastifyRequest, reply: FastifyReply) => {
    const body = req.body as { packet: unknown; permit?: unknown };
    const packet = sdk(() => decodePacket(body.packet));
    const now = clock();
    sdk(() => checkPacketTime(packet, now));
    const json = JSON.stringify(packet);
    const digest = sha256Hex(json);
    const [recipient, blocked, queued] = await Promise.all([
      identityStore.read(packet.to), blocks.isBlocked(packet.to, packet.from), messageStore.isQueued(packet.to, digest),
    ]);
    // Before the queue is consulted or any bucket charged, so a blocked sender's resend learns nothing of the queue.
    if (!recipient || blocked) throw notPermitted();
    if (queued) return { ok: true };
    const network = networkOf(req);
    let kind: 'normal' | 'stranger';
    if (body.permit !== undefined) {
      if (permittedSubject(recipient, body.permit, packet.from, now) === null) throw notPermitted();
      await enforceRate(rateLimiter, `send:${packet.to}:${packet.from}`, config.sendRateLimit, 60, 'identity');
      kind = 'normal';
    } else {
      const [contact, live] = await Promise.all([
        cards.contactOf(packet.to, recipient.lastHash), descriptors.isLive(packet.to, recipient.lastHash, now),
      ]);
      if (contact !== 'open' || !live) throw notPermitted();
      await enforceRate(rateLimiter, `stranger-ip:${network}`, config.strangerIpRateLimit, 3600, 'network');
      // Before the recipient's own bucket: what one network sends beyond its part must not use up what the others may send.
      await enforceRate(rateLimiter, `stranger-share:${packet.to}:${network}`, strangerNetworkRateLimit, 3600, 'identity');
      await enforceRate(rateLimiter, `stranger-to:${packet.to}`, config.strangerRecipientRateLimit, 3600, 'identity');
      kind = 'stranger';
    }
    const result = await messageStore.enqueue(packet.to, json, digest, kind, { sender: packet.from, network });
    switch (result.status) {
      case 'enqueued': {
        const listening = await deps.sseRegistry.notify(packet.to);
        // Only once the response is written, so neither it nor its timing reveals whether the recipient registered a wake.
        const { dispatcher } = deps;
        if (dispatcher && listening === 0) reply.raw.once('finish', () => dispatcher.queued(packet.to));
        return { ok: true };
      }
      case 'duplicate':
        return { ok: true };
      case 'unknown_peer': // unregistered since it was read
        throw notPermitted();
      case 'recipient_inbox_full':
        throw full(kind === 'stranger' ? 'stranger allowance is full' : undefined);
      case 'network_slots_full':
        throw full('stranger allowance share of this client network is full');
      case 'sender_share_full':
        throw full("sender's share of the recipient queue is full");
      case 'registration_network_full':
        throw new RelayError('rate_limited', "the recipient's registration network is over its storage budget", BUSY_RETRY_SECONDS);
      case 'relay_busy':
        throw relayBusy();
    }
  });
}
