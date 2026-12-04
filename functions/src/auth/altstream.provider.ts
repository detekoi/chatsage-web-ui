/**
 * AltStream auth provider: sign-in with a bot token the streamer pastes.
 *
 * The token is a bot token the owner created in AltStream, locked to their channel. The checks:
 *   1. The token looks like one (shape check, before any network call).
 *   2. AltStream knows it, and it is not revoked.
 *   3. The token can read the channel's owner (`/api/v2/users/{channel}`), which gives the stable
 *      user id (a UUID) and display name. That user must hold the `broadcaster` role.
 *   4. When AltStream says who created the token (`createdById`), that is the channel owner. A bot
 *      token made by anyone else (for example a moderator) must not open the owner's dashboard.
 *
 * Identity: userId "as:<id>", userLogin the channel name in lowercase.
 * The credential is a secret: it is never logged and never put in an error.
 */

import { getUser, lookupBotToken, AltstreamApiError } from "@/altstream/client";
import { PLATFORM_ALTSTREAM, ALTSTREAM_PREFIX, isValidLogin, isAltstreamUserId } from "@/utils/platform";
import { AuthProvider, AuthProviderError, VerifiedIdentity } from "./provider";

export interface AltstreamCredential {
  token: string;
}

export interface AltstreamVerifiedIdentity extends VerifiedIdentity {
  /** To be stored by the caller at users/{as:id}/private/altstream. */
  botToken: string;
  botName: string | null;
  tokenId: string;
  tokenPrefix: string | null;
}

/** "as_bot_" then letters and digits. A real token is "as_bot_" plus 48 hex characters (55 in all). */
export const ALTSTREAM_BOT_TOKEN_PATTERN = /^as_bot_[A-Za-z0-9]{16,128}$/;

function fromApiError(error: unknown): AuthProviderError {
  if (error instanceof AltstreamApiError) {
    if (error.kind === "rate_limited") return new AuthProviderError("altstream_rate_limited", 503);
    if (error.kind === "unauthorized" || error.kind === "not_found") return new AuthProviderError("token_not_found", 401);
  }
  return new AuthProviderError("altstream_unavailable", 502);
}

export const altstreamAuthProvider: AuthProvider<AltstreamCredential, AltstreamVerifiedIdentity> = {
  platform: PLATFORM_ALTSTREAM,

  async verify(credential: AltstreamCredential): Promise<AltstreamVerifiedIdentity> {
    const token = typeof credential?.token === "string" ? credential.token.trim() : "";
    if (!ALTSTREAM_BOT_TOKEN_PATTERN.test(token)) {
      throw new AuthProviderError("malformed_token", 400);
    }

    let record;
    try {
      record = await lookupBotToken(token);
    } catch (error) {
      throw fromApiError(error);
    }
    if (!record) throw new AuthProviderError("token_not_found", 401);
    if (record.revokedAt) throw new AuthProviderError("token_revoked", 401);

    const login = record.channel.toLowerCase();
    if (!isValidLogin(PLATFORM_ALTSTREAM, login)) {
      throw new AuthProviderError("invalid_channel", 400);
    }

    let owner;
    try {
      owner = await getUser(login, token);
    } catch (error) {
      throw fromApiError(error);
    }

    // The channel's own user must be its broadcaster. AltStream user IDs are UUIDs.
    if (owner.roles.broadcaster !== true) {
      throw new AuthProviderError("token_not_owner", 403);
    }

    const userId = `${ALTSTREAM_PREFIX}${owner.id}`;
    if (!isAltstreamUserId(userId)) {
      throw new AuthProviderError("invalid_channel", 400);
    }

    // `createdById` may be absent from the early-preview answer. When it is there, it must match.
    if (record.createdById && record.createdById !== owner.id) {
      throw new AuthProviderError("token_not_owner", 403);
    }

    return {
      platform: PLATFORM_ALTSTREAM,
      userId,
      userLogin: login,
      displayName: owner.displayName,
      email: null,
      botToken: token,
      botName: record.botName,
      tokenId: record.id,
      tokenPrefix: record.tokenPrefix,
    };
  },
};
