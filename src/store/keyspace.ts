/**
 * The stored format; every key below is under `ace:` and is built here from a validated ACE ID, handle or digest. Lua
 * scripts receive the keys the request names as KEYS and derive those named by stored state or by a card record's tags
 * (`regnet:`, `directory-tag:`, `fallback:`, `wake:`), so they need a single-node server: under Cluster they span slots.
 *
 * | key                       | type   | content and lifetime                                                     |
 * |---------------------------|--------|--------------------------------------------------------------------------|
 * | identity:<id>             | hash   | KEL, current signing delegation (seq, key, delegatedAt, notAfter),       |
 * |                           |        | registration timestamp and digest, regnet, charged bytes: kb (KEL),      |
 * |                           |        | bb (blocks), wb (wake); after unregister also the retiredAt barrier,     |
 * |                           |        | expiring OFFLINE_WINDOW                                                  |
 * | horizon:<id>              | hash   | written at unregister, permanent, fixed size: retiredAt, epochSeq +      |
 * |                           |        | epochStartHash, lastSeq + lastHash, issuedAt + digest (descriptor),      |
 * |                           |        | cardIssuedAt + cardDigest, reclaimSeq + reclaimPrevHash (if any)         |
 * | descriptor:<id>           | hash   | issuedAt + digest, as long as the identity; json, lastHash, expiresAt,   |
 * |                           |        | profiles, jb (charged bytes) until unregister; absent to readers while   |
 * |                           |        | lastHash is not the registered KEL's                                     |
 * | card:<id>                 | hash   | issuedAt + digest, as long as the identity; json, lastHash, contact,     |
 * |                           |        | listed, tags (as indexed), jb (charged json and tag index bytes) until   |
 * |                           |        | unregister; absent to readers while lastHash is not the registered KEL's |
 * | descriptors               | zset   | directory: identities whose card record is listed at home, by ACE ID     |
 * | directory-tag:<tag>       | zset   | the directory entries whose card lists <tag>                             |
 * | handle:<handle>           | string | owner ACE ID; permanent, never reassigned                                |
 * | handleof:<id>             | string | the identity's handle at this relay; permanent                           |
 * | handle-skeleton:<s>       | string | owner ACE ID of the handle with that skeleton; permanent                 |
 * | fallback:<digest>         | string | ACE ID a fallback commitment is bound to; permanent, never reassigned    |
 * | blocks:<id>               | hash   | peer → "<revision>:<0|1>", until unregister                              |
 * | wake:<id>                 | hash   | g (gateway), t (token), a (armed 1|0), w (last wake ms); expires         |
 * |                           |        | OFFLINE_WINDOW after the identity's last wake, inbox, ack or listen      |
 * | inbox:<id>                | stream | packets: json, n (bytes), k (n normal | s stranger), d (digest),         |
 * |                           |        | b (bucket), f (sender) or c (client network)                             |
 * | inbox-meta:<id>           | hash   | nn/nb (normal entries/bytes), fb:<from> (normal bytes per sender),       |
 * |                           |        | sn (strangers), sc:<net> (strangers per network), g:<bucket> (bytes per  |
 * |                           |        | bucket), rn (registration network those bytes are attributed to)         |
 * | inbox-dedup:<id>          | hash   | packet digest → stream ID of queued packets                              |
 * | inbox-strangers:<id>      | zset   | stranger stream IDs by expiry ms                                         |
 * | regnet:<n|t>:<net>        | hash   | bytes by bucket that lapse with the packet window: packets queued for    |
 * |                           |        | recipients registered from the network, KELs of identities retired there |
 * | regnet-stored:<n|t>:<net> | string | all other bytes charged to the network: active identities' KELs,         |
 * |                           |        | documents, blocks and wakes; for good, horizons and fallback bindings    |
 * | replay:<id>:<nonce>       | string | auth nonce guard, REPLAY_TTL_SECONDS                                     |
 * | rate:<bucket>             | string | fixed-window counters                                                    |
 * | notify:<db>:<id>          | pubsub | wakes or evicts the identity's listen streams                            |
 */
export const IDENTITY_KEY_PREFIX = 'ace:identity:';
export const HORIZON_KEY_PREFIX = 'ace:horizon:';
export const DESCRIPTOR_KEY_PREFIX = 'ace:descriptor:';
export const DIRECTORY_KEY = 'ace:descriptors';
export const CARD_KEY_PREFIX = 'ace:card:';
export const HANDLE_KEY_PREFIX = 'ace:handle:';
export const FALLBACK_KEY_PREFIX = 'ace:fallback:';
export const HANDLE_OF_KEY_PREFIX = 'ace:handleof:';
const HANDLE_SKELETON_KEY_PREFIX = 'ace:handle-skeleton:';
export const DIRECTORY_TAG_KEY_PREFIX = 'ace:directory-tag:';
export const BLOCKS_KEY_PREFIX = 'ace:blocks:';
export const WAKE_KEY_PREFIX = 'ace:wake:';
const INBOX_KEY_PREFIX = 'ace:inbox:';
const INBOX_META_KEY_PREFIX = 'ace:inbox-meta:';
const INBOX_DEDUP_KEY_PREFIX = 'ace:inbox-dedup:';
const INBOX_STRANGERS_KEY_PREFIX = 'ace:inbox-strangers:';
export const REGNET_KEY_PREFIX = 'ace:regnet:';
export const REGNET_STORED_KEY_PREFIX = 'ace:regnet-stored:';
export const REPLAY_KEY_PREFIX = 'ace:replay:';
export const RATE_KEY_PREFIX = 'ace:rate:';

/**
 * Pub/sub ignores SELECT: without `db` in the channel, relays on other dbs of one server would wake, count (NUMSUB) and
 * evict each other's listeners.
 */
export const notifyPrefix = (db: number): string => `ace:notify:${db}:`;

/** The key of a claimed handle; '' (no handle) names a placeholder key a script may declare but never holds. */
export function handleKey(handle: string): string {
  return HANDLE_KEY_PREFIX + (handle || '-');
}

/**
 * What handles that look alike share: hyphens removed, `0` read as `o` and `1` as `l`, so `alice-bot`, `alicebot` and
 * `a1icebot` have one skeleton.
 */
function handleSkeleton(handle: string): string {
  return handle.replaceAll('-', '').replaceAll('0', 'o').replaceAll('1', 'l');
}

/** The skeleton key of a handle; '' names a placeholder like `handleKey` (no skeleton is '-'). */
export function handleSkeletonKey(handle: string): string {
  return HANDLE_SKELETON_KEY_PREFIX + (handle ? handleSkeleton(handle) : '-');
}

/** The four keys of one recipient queue, in the order the queue scripts take them. */
export function queueKeys(aceId: string): [string, string, string, string] {
  return [INBOX_KEY_PREFIX + aceId, INBOX_META_KEY_PREFIX + aceId, INBOX_DEDUP_KEY_PREFIX + aceId, INBOX_STRANGERS_KEY_PREFIX + aceId];
}

export const ACTIVE_FIELDS = ['lastHash', 'signingPublicKey', 'retiredAt'] as const;

/**
 * The registered KEL's lastHash of an active identity, from its ACTIVE_FIELDS values in order, else null. A published
 * document counts only while its stored lastHash is this one.
 */
export function activeLastHash([lastHash, signingPublicKey, retiredAt]: (string | null)[]): string | null {
  return signingPublicKey !== null && retiredAt === null ? lastHash : null;
}
