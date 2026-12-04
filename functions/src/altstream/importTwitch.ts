/**
 * One-time import of an owner's Twitch channel setup into their AltStream channel.
 *
 * Copies the channel-scoped documents from the Twitch key (bare broadcaster ID) to the AltStream
 * key ("as:<id>"). Each destination document is created only if it does not exist yet, so an
 * import never overwrites anything the streamer already set up, and a second run copies nothing
 * new. The Twitch channel is only read.
 *
 * Copied (collection: subcollections):
 *   customCommands: commands, checkinConfig   channelCommands   channelTimers: timers
 *   autoChatConfigs   channelLanguages   channelResponseStyles   channelPersonas
 *   triviaGameConfigs   geoGameConfigs   riddleGameConfigs   timedGameConfigs   channelQuotes: items
 *
 * Adjusted on the way:
 *   - `channelName` becomes the AltStream login; `twitchUserId` is replaced by the platform fields.
 *   - The check-in config keeps its text and AI settings, but not `rewardId`: that is a Twitch
 *     reward. It starts switched off, so the streamer picks an AltStream reward first.
 *   - Timed games drop their run state (`lastRunAt`, `lastGame`).
 *
 * Never copied, because the chatter ids differ per platform or the data is a secret:
 *   - Twitch tokens (users/{id}/private/*)
 *   - memories and pending memories (channelMemories, channelMemoryPending): they name chatters
 *   - chatter data: trivia/geo/riddle player stats and game history, userTranslations, the
 *     check-in counters (customCommands/{id}/checkinCounters), inferenceHistory, conversations
 *   - channel state that belongs to the running bot: leases, inbox, shared caches, managedChannels
 */

import { Firestore, DocumentReference } from "@google-cloud/firestore";
import { FieldValue } from "@/config/database";
import {
  AUTO_CHAT_COLLECTION,
  CHANNEL_COMMANDS_COLLECTION,
  CHANNEL_LANGUAGES_COLLECTION,
  CHANNEL_QUOTES_COLLECTION,
  CHANNEL_TIMERS_COLLECTION,
  CHANNELS_COLLECTION,
  CUSTOM_COMMANDS_COLLECTION,
  GAME_CONFIGS,
  GAME_IDS,
  PERSONA_COLLECTION,
  RESPONSE_STYLE_COLLECTION,
  TIMED_GAMES_COLLECTION,
} from "@/config/constants";
import { logger } from "@/config/logger";
import { platformFieldsFor } from "@/utils/channelKey";
import { isAltstreamUserId, isTwitchUserId } from "@/utils/platform";

type Doc = Record<string, unknown>;

interface ImportSpec {
  collection: string;
  subcollections?: Record<string, (data: Doc) => Doc>;
  /** Fields to remove from the parent document. */
  dropFields?: string[];
}

const keep = (data: Doc) => data;

/**
 * The check-in settings, minus the Twitch reward and its title and cost, and off until an AltStream
 * reward is chosen. An AltStream config has none of those three fields.
 */
const checkinConfig = (data: Doc): Doc => {
  const copy = { ...data };
  delete copy.rewardId;
  delete copy.title;
  delete copy.cost;
  copy.enabled = false;
  return copy;
};

export const IMPORT_SPECS: readonly ImportSpec[] = [
  { collection: CUSTOM_COMMANDS_COLLECTION, subcollections: { commands: keep, checkinConfig } },
  { collection: CHANNEL_COMMANDS_COLLECTION },
  { collection: CHANNEL_TIMERS_COLLECTION, subcollections: { timers: keep } },
  { collection: AUTO_CHAT_COLLECTION },
  { collection: CHANNEL_LANGUAGES_COLLECTION },
  { collection: RESPONSE_STYLE_COLLECTION },
  { collection: PERSONA_COLLECTION },
  ...GAME_IDS.map((id) => ({ collection: GAME_CONFIGS[id].collection })),
  { collection: TIMED_GAMES_COLLECTION, dropFields: ["lastRunAt", "lastGame"] },
  { collection: CHANNEL_QUOTES_COLLECTION, subcollections: { items: keep } },
];

export type ImportFailure = "invalid_ids" | "channel_missing" | "already_imported";

export interface ImportResult {
  ok: boolean;
  reason?: ImportFailure;
  copied: number;
  skipped: number;
}

const ALREADY_EXISTS = 6;

/** Creates the document unless it exists. Returns true when it was created. */
async function createIfMissing(ref: DocumentReference, data: Doc): Promise<boolean> {
  try {
    await ref.create(data);
    return true;
  } catch (error) {
    if ((error as { code?: number }).code === ALREADY_EXISTS) return false;
    throw error;
  }
}

/** Runs the tasks a few at a time. */
async function inChunks<T>(items: T[], size: number, run: (item: T) => Promise<void>): Promise<void> {
  for (let index = 0; index < items.length; index += size) {
    await Promise.all(items.slice(index, index + size).map(run));
  }
}

export async function importTwitchChannel(
  db: Firestore,
  { twitchUserId, altstreamUserId }: { twitchUserId: string; altstreamUserId: string },
): Promise<ImportResult> {
  if (!isTwitchUserId(twitchUserId) || !isAltstreamUserId(altstreamUserId)) {
    return { ok: false, reason: "invalid_ids", copied: 0, skipped: 0 };
  }

  const managedRef = db.collection(CHANNELS_COLLECTION).doc(altstreamUserId);
  const managed = await managedRef.get();
  if (!managed.exists) return { ok: false, reason: "channel_missing", copied: 0, skipped: 0 };
  if (managed.data()?.importedFromTwitch) return { ok: false, reason: "already_imported", copied: 0, skipped: 0 };

  const altstreamLogin = String(managed.data()?.channelName || "");
  const destFields = platformFieldsFor({ userId: altstreamUserId });
  let copied = 0;
  let skipped = 0;
  const count = (created: boolean) => { if (created) copied += 1; else skipped += 1; };

  for (const spec of IMPORT_SPECS) {
    const source = db.collection(spec.collection).doc(twitchUserId);
    const dest = db.collection(spec.collection).doc(altstreamUserId);

    const parent = await source.get();
    if (parent.exists) {
      const data: Doc = { ...(parent.data() as Doc) };
      for (const field of spec.dropFields ?? []) delete data[field];
      if ("twitchUserId" in data) {
        delete data.twitchUserId;
        Object.assign(data, destFields);
      }
      if ("channelName" in data) data.channelName = altstreamLogin;
      count(await createIfMissing(dest, data));
    }

    for (const [name, transform] of Object.entries(spec.subcollections ?? {})) {
      const snapshot = await source.collection(name).get();
      await inChunks(snapshot.docs, 20, async (doc) => {
        count(await createIfMissing(dest.collection(name).doc(doc.id), transform({ ...(doc.data() as Doc) })));
      });
    }
  }

  await managedRef.set(
    { importedFromTwitch: { twitchUserId, at: FieldValue.serverTimestamp() } },
    { merge: true },
  );
  logger.info("Imported a Twitch channel setup", { altstreamUserId, twitchUserId, copied, skipped });

  return { ok: true, copied, skipped };
}
