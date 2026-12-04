/**
 * Platform identity helpers.
 *
 * The dashboard serves channels on two platforms: Twitch and AltStream. The
 * two never share a key, so a Twitch channel and an AltStream channel with the
 * same login stay apart.
 *
 *   Twitch    keys and ids are bare, exactly as they always were:
 *             channel document key "123456", chat-side channel name "bob".
 *   AltStream keys and ids carry the prefix "as:":
 *             channel document key "as:3afbc509-b57a-44d8-98b1-dfa0586bb9a9", chat-side channel name
 *             "as:bob". The part after the prefix is opaque.
 *
 * `managedChannels` documents may carry `platform` (absent means Twitch) and
 * `platformUserId`. `channelName` on them stays the bare login. A session JWT
 * may carry a `platform` claim (absent means Twitch). For an AltStream session
 * `userId` is "as:<id>" and `login` is the bare login.
 *
 * The bots implement the same scheme (twitch-knowledge-bot/src/lib/platform.js
 * and the TTS bot). Change all of them together.
 */

export const PLATFORM_TWITCH = "twitch";
export const PLATFORM_ALTSTREAM = "altstream";

export const PLATFORMS = [PLATFORM_TWITCH, PLATFORM_ALTSTREAM] as const;

export type Platform = (typeof PLATFORMS)[number];

/** Prefix on every AltStream key, id, and chat-side channel name. */
export const ALTSTREAM_PREFIX = "as:";

/**
 * AltStream login pattern. UNCONFIRMED: the real rules come from the AltStream
 * API check. This is the one place to change it.
 */
export const ALTSTREAM_LOGIN_PATTERN = /^[a-z0-9_]{1,40}$/;

/** The opaque part of an AltStream id, after the prefix (a UUID, for example "3afbc509-b57a-44d8-98b1-dfa0586bb9a9"). */
export const ALTSTREAM_ID_PATTERN = /^[A-Za-z0-9_-]+$/;

/** A Twitch user ID is all digits. */
export const TWITCH_ID_PATTERN = /^\d+$/;

/** Twitch login: 4-25 characters, letters, digits, underscore (same rule as sanitizeUsername). */
export const TWITCH_LOGIN_PATTERN = /^[a-z0-9_]{4,25}$/;

// ─── Reading and building keys ───────────────────────────────────────────────

/**
 * The platform a key, id, or chat-side channel name belongs to. Anything
 * without the AltStream prefix is Twitch, which keeps every existing value
 * working.
 */
export function platformOf(value: unknown): Platform {
  return typeof value === "string" && value.startsWith(ALTSTREAM_PREFIX) ?
    PLATFORM_ALTSTREAM :
    PLATFORM_TWITCH;
}

/** The value without its platform prefix. A bare value is returned unchanged. */
export function stripPlatform(value: string): string {
  return platformOf(value) === PLATFORM_ALTSTREAM ? value.slice(ALTSTREAM_PREFIX.length) : value;
}

/**
 * The value in the form the given platform uses: bare for Twitch, prefixed for
 * AltStream. Any existing prefix is dropped first, so the call is idempotent.
 */
export function withPlatform(platform: Platform, value: string): string {
  const bare = stripPlatform(String(value));
  return platform === PLATFORM_ALTSTREAM ? `${ALTSTREAM_PREFIX}${bare}` : bare;
}

/** True when the value names a known platform. */
export function isPlatform(value: unknown): value is Platform {
  return typeof value === "string" && (PLATFORMS as readonly string[]).includes(value);
}

/** The name to show a user ("Twitch", "AltStream"). A product name, not translated. */
export function platformDisplayName(platform: Platform): string {
  return platform === PLATFORM_ALTSTREAM ? "AltStream" : "Twitch";
}

// ─── Validators ──────────────────────────────────────────────────────────────

/** True for a bare Twitch broadcaster or user ID. */
export function isTwitchUserId(value: unknown): value is string {
  return typeof value === "string" && TWITCH_ID_PATTERN.test(value);
}

/** True for an AltStream id including its prefix ("as:usr_1"). */
export function isAltstreamUserId(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.startsWith(ALTSTREAM_PREFIX) &&
    ALTSTREAM_ID_PATTERN.test(value.slice(ALTSTREAM_PREFIX.length))
  );
}

/** True when the value is a valid channel document key for either platform. */
export function isChannelKey(value: unknown): value is string {
  return isTwitchUserId(value) || isAltstreamUserId(value);
}

/** True when the value is a valid user id for the given platform. */
export function isUserIdFor(platform: Platform, value: unknown): value is string {
  return platform === PLATFORM_ALTSTREAM ? isAltstreamUserId(value) : isTwitchUserId(value);
}

/** True when the bare login is valid for the given platform (case-insensitive). */
export function isValidLogin(platform: Platform, login: unknown): boolean {
  if (typeof login !== "string") return false;
  const lower = login.trim().toLowerCase();
  return platform === PLATFORM_ALTSTREAM ?
    ALTSTREAM_LOGIN_PATTERN.test(lower) :
    TWITCH_LOGIN_PATTERN.test(lower);
}

// ─── Capabilities ────────────────────────────────────────────────────────────

/**
 * What a platform offers. The dashboard hides a card when its capability is
 * false, and Twitch-only routes refuse a session that lacks the capability.
 */
export interface PlatformCapabilities {
  cheers: boolean;
  follows: boolean;
  vip: boolean;
  announcements: boolean;
  ads: boolean;
  followage: boolean;
  rewardCreate: boolean;
  sharedChat: boolean;
}

export type Capability = keyof PlatformCapabilities;

export const PLATFORM_CAPABILITIES: Readonly<Record<Platform, Readonly<PlatformCapabilities>>> = {
  [PLATFORM_TWITCH]: {
    cheers: true,
    follows: true,
    vip: true,
    announcements: true,
    ads: true,
    followage: true,
    rewardCreate: true,
    sharedChat: true,
  },
  [PLATFORM_ALTSTREAM]: {
    cheers: false,
    follows: false,
    vip: false,
    announcements: false,
    ads: false,
    followage: false,
    rewardCreate: false,
    sharedChat: false,
  },
};

/** A copy of the capability map for a platform. */
export function platformCapabilities(platform: Platform): PlatformCapabilities {
  return { ...PLATFORM_CAPABILITIES[platform] };
}
