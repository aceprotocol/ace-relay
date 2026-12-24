import { publicHttpsFetch } from '@ace-protocol/sdk';
import type { FastifyBaseLogger } from 'fastify';
import { acceptsGateway, type RelayConfig } from '../config.js';
import type { WakeStore } from '../store/wake.js';

/** Bytes of a gateway response that are read (and discarded). */
const RESPONSE_LIMIT_BYTES = 4096;
const RETRY_DELAY_MS = 1000;

export class WakeDispatcher {
  private readonly deferred = new Map<string, NodeJS.Timeout>();
  private readonly fetch: typeof fetch;
  private closed = false;

  constructor(
    private readonly store: WakeStore,
    private readonly sse: { listening(aceId: string): Promise<boolean> },
    private readonly config: RelayConfig,
    private readonly log: Pick<FastifyBaseLogger, 'error'>,
    fetchImpl?: typeof fetch,
  ) {
    // A gateway is a URL a client names: this fetch reaches only public addresses and follows no redirects.
    this.fetch = fetchImpl ?? publicHttpsFetch({ timeoutMs: config.wakeTimeoutMs, maxResponseBytes: RESPONSE_LIMIT_BYTES });
  }

  get enabled(): boolean {
    return this.config.wakeGateways.length > 0;
  }

  /** Call only after the send's response is written and when no listen stream took the entry. Never throws; runs detached. */
  queued(aceId: string): void {
    if (this.closed || this.deferred.has(aceId)) return;
    void this.run(aceId).catch((err: unknown) => this.log.error({ err, aceId }, 'wake failed'));
  }

  close(): void {
    this.closed = true;
    for (const t of this.deferred.values()) clearTimeout(t);
    this.deferred.clear();
  }

  private async run(aceId: string): Promise<void> {
    const taken = await this.store.take(aceId, Date.now(), this.config.wakeMinIntervalSeconds * 1000);
    if (taken === null) return;
    if ('deferMs' in taken) {
      if (this.closed || this.deferred.has(aceId)) return;
      const timer = setTimeout(() => {
        this.deferred.delete(aceId);
        // The registration stays armed; a stream opened meanwhile delivers instead.
        void this.sse.listening(aceId).then((on) => { if (!on) this.queued(aceId); })
          .catch((err: unknown) => this.log.error({ err, aceId }, 'wake failed'));
      }, taken.deferMs);
      timer.unref();
      this.deferred.set(aceId, timer);
      return;
    }
    const { gateway, token } = taken.wake;
    // The operator may have removed the gateway since it was registered.
    if (!acceptsGateway(this.config, gateway)) return;
    for (let attempt = 0; attempt < 2; attempt++) {
      if (attempt > 0) await new Promise((r) => setTimeout(r, RETRY_DELAY_MS).unref());
      let status: number;
      try {
        status = (await this.fetch(gateway, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ token }) })).status;
      } catch (err) {
        this.log.error({ err: err instanceof Error ? err.message : String(err), aceId, attempt }, 'wake request failed');
        continue;
      }
      if (status === 404 || status === 410) {
        await this.store.clear(aceId, token);
        return;
      }
      if (status < 500 && status !== 429) return; // 2xx, or a refusal a retry cannot change
    }
  }
}
