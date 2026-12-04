/**
 * Firestore document keys for channel-scoped data.
 *
 * Every per-channel collection the dashboard writes (timers, custom commands,
 * command settings, auto-chat, language, check-in, personas) is keyed by the
 * broadcaster's platform user ID, never by login. Logins are mutable: a user
 * can rename, and a platform eventually releases the old name for someone else
 * to register, so a login-keyed document orphans on rename and can be
 * inherited by the next owner of the name. The bot reads the same documents
 * through twitch-knowledge-bot/src/lib/channelKey.js; keep the two in step.
 *
 * Twitch keys are the bare numeric broadcaster ID, exactly as before. AltStream
 * keys are "as:<id>" (see utils/platform), so the two platforms cannot collide.
 *
 * The login is still stored on the parent document as `channelName`, for
 * readability in the console only. Nothing should look a channel up by it.
 */

import { Platform, PLATFORM_ALTSTREAM, isChannelKey, platformOf, stripPlatform, withPlatform } from "./platform";

export interface ChannelIdentity {
  userId: string;
  login: string;
  /** Absent means Twitch. When present it must agree with the prefix of `userId`. */
  platform?: Platform;
}

/**
 * The document key for the authenticated broadcaster's channel data.
 * @throws when the session carries no usable platform user ID, or the platform
 *   claim disagrees with the ID, which should be impossible past the JWT
 *   middleware and is therefore a bug, not a 4xx.
 */
export function channelDocKey(user: ChannelIdentity): string {
  const id = user?.userId ? String(user.userId).trim() : "";
  if (!isChannelKey(id)) {
    throw new Error(`No broadcaster ID for channel "${user?.login ?? "?"}"`);
  }
  if (user.platform && user.platform !== platformOf(id)) {
    throw new Error(`Platform "${user.platform}" does not match the ID for channel "${user.login ?? "?"}"`);
  }
  return id;
}

/** The platform of the session's channel. A session with no claim is Twitch. */
export function channelPlatform(user: Pick<ChannelIdentity, "userId" | "platform">): Platform {
  return user?.platform ?? platformOf(user?.userId);
}

/**
 * The channel name as the bot knows it in memory and in its chat queue: the
 * bare login for Twitch, "as:<login>" for AltStream.
 */
export function botChannelName(user: Pick<ChannelIdentity, "login" | "userId" | "platform">): string {
  return withPlatform(channelPlatform(user), String(user.login).toLowerCase());
}

/**
 * The fields that name a channel's platform on a Firestore document. A Twitch
 * channel gets `twitchUserId` only, so its documents stay as they were; an
 * AltStream channel gets `platform` and `platformUserId` (the id without its
 * prefix).
 */
export function platformFieldsFor(user: Pick<ChannelIdentity, "userId" | "platform">): Record<string, string> {
  const key = String(user.userId).trim();
  if (channelPlatform(user) === PLATFORM_ALTSTREAM) {
    return { platform: PLATFORM_ALTSTREAM, platformUserId: stripPlatform(key) };
  }
  return { twitchUserId: key };
}

/**
 * Whether two identities are the same channel. Compares the platform AND the
 * platform user ID, never the login: a Twitch channel and an AltStream channel
 * can share a login and are still two channels, and a login can change hands.
 * Use this for every "may this user act on this channel" check.
 */
export function sameChannel(
  a: Pick<ChannelIdentity, "userId" | "platform">,
  b: Pick<ChannelIdentity, "userId" | "platform">,
): boolean {
  const idA = String(a?.userId ?? "").trim();
  const idB = String(b?.userId ?? "").trim();
  if (!isChannelKey(idA) || !isChannelKey(idB)) return false;
  return channelPlatform({ userId: idA, platform: a.platform }) === channelPlatform({ userId: idB, platform: b.platform }) &&
    idA === idB;
}
