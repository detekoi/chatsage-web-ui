/**
 * Re-checks an AltStream session against the stored bot token.
 *
 * A session JWT lasts seven days, but the streamer can remove the bot token in AltStream at any
 * time. `/api/auth/status` calls this so a removed token ends access at the next dashboard load.
 * A good answer is cached in memory for five minutes per user, so the dashboard does not spend
 * AltStream's 60 calls a minute. Each instance keeps its own cache, which is fine: the worst case
 * is one extra lookup per instance.
 *
 * If AltStream cannot be reached, the session is not ended: V2 is an early preview, and an
 * outage there must not sign every streamer out. The result is `unreachable` and is not cached.
 */

import { getDb } from "@/config/database";
import { ALTSTREAM_STATUS_CACHE_TTL_MS } from "@/config/constants";
import { logger } from "@/config/logger";
import { getAltstreamCredential } from "./credentials";
import { AltstreamApiError, lookupBotToken } from "./client";

export type AltstreamSessionState = "ok" | "missing" | "revoked" | "unreachable";

const verifiedUntil = new Map<string, number>();

/** Forget one user's cached answer, or all of them. */
export function clearAltstreamSessionCache(userId?: string): void {
  if (userId) verifiedUntil.delete(userId);
  else verifiedUntil.clear();
}

export async function checkAltstreamSession(userId: string): Promise<AltstreamSessionState> {
  const until = verifiedUntil.get(userId);
  if (until && until > Date.now()) return "ok";
  verifiedUntil.delete(userId);

  const credential = await getAltstreamCredential(getDb(), userId);
  if (!credential) return "missing";

  try {
    const record = await lookupBotToken(credential.botToken);
    if (!record || record.revokedAt) return "revoked";
    if (credential.tokenId && record.id !== credential.tokenId) return "revoked";
  } catch (error) {
    if (error instanceof AltstreamApiError) {
      logger.warn("Could not re-check the AltStream bot token", { userId, kind: error.kind });
      return "unreachable";
    }
    throw error;
  }

  verifiedUntil.set(userId, Date.now() + ALTSTREAM_STATUS_CACHE_TTL_MS);
  return "ok";
}
