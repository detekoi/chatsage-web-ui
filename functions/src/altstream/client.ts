/**
 * The one place that calls the AltStream HTTP API.
 *
 * Every other module goes through these functions, the way every Twitch call goes through the
 * Twitch services. V2 of the AltStream API is an early preview, so each response is parsed
 * defensively: a missing or oddly shaped field becomes a clear error, never a crash.
 *
 * Bot tokens are secrets. They are sent only to AltStream, and no log line, error message or
 * thrown object from this module carries one. Errors are rebuilt from the status code, so the
 * request URL (which holds the token for the lookup call) is never exposed.
 *
 * AltStream allows 60 requests per minute per IP. A small in-process window keeps one instance
 * well under that, and a 429 from AltStream becomes a `rate_limited` error.
 */

import axios from "axios";
import { ALTSTREAM_API_BASE } from "@/config/constants";
import { logger } from "@/config/logger";

export const ALTSTREAM_TIMEOUT_MS = 10_000;

/** One instance stays under this many calls a minute; AltStream allows 60 per IP. */
const MAX_CALLS_PER_MINUTE = 45;
const callTimes: number[] = [];

export type AltstreamErrorKind =
  | "not_found"
  | "unauthorized"
  | "rate_limited"
  | "unavailable"
  | "bad_response";

export class AltstreamApiError extends Error {
  constructor(public readonly kind: AltstreamErrorKind, public readonly status?: number) {
    super(`AltStream request failed: ${kind}${status ? ` (${status})` : ""}`);
    this.name = "AltstreamApiError";
  }
}

/** Test hook: forget the in-process call window. */
export function resetAltstreamClientState(): void {
  callTimes.length = 0;
}

function takeCallSlot(): void {
  const now = Date.now();
  while (callTimes.length && now - callTimes[0] > 60_000) callTimes.shift();
  if (callTimes.length >= MAX_CALLS_PER_MINUTE) {
    throw new AltstreamApiError("rate_limited");
  }
  callTimes.push(now);
}

interface GetOptions {
  params?: Record<string, string>;
  bearer?: string;
}

/** GET a JSON body. Throws AltstreamApiError only. */
async function getJson(path: string, { params, bearer }: GetOptions = {}): Promise<unknown> {
  takeCallSlot();

  let response;
  try {
    response = await axios.get(`${ALTSTREAM_API_BASE}${path}`, {
      params,
      headers: {
        Accept: "application/json",
        ...(bearer ? { Authorization: `Bearer ${bearer}` } : {}),
      },
      timeout: ALTSTREAM_TIMEOUT_MS,
      // Read every status here, so no axios error (which carries the URL) is ever thrown.
      validateStatus: () => true,
    });
  } catch (error) {
    // A network failure or a timeout. Log the code only.
    logger.warn("AltStream request failed", { path, code: (error as { code?: string }).code });
    throw new AltstreamApiError("unavailable");
  }

  const { status } = response;
  if (status === 404) throw new AltstreamApiError("not_found", status);
  if (status === 401 || status === 403) throw new AltstreamApiError("unauthorized", status);
  if (status === 429) throw new AltstreamApiError("rate_limited", status);
  if (status < 200 || status >= 300) throw new AltstreamApiError("unavailable", status);
  if (response.data === null || typeof response.data !== "object") {
    throw new AltstreamApiError("bad_response", status);
  }
  return response.data;
}

const asString = (value: unknown): string | null =>
  typeof value === "string" && value.trim() !== "" ? value.trim() : null;

const asRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === "object" ? value as Record<string, unknown> : {};

// ─── Bot token lookup ────────────────────────────────────────────────────────

export interface AltstreamBotToken {
  id: string;
  /** The channel the token is locked to, as AltStream names it. */
  channel: string;
  botName: string | null;
  /** Safe to show and store; the real token is never returned by AltStream. */
  tokenPrefix: string | null;
  createdById: string | null;
  createdAt: string | null;
  revokedAt: string | null;
}

/**
 * Looks a bot token up. Resolves with null when AltStream does not know the token.
 *
 * `GET /api/v2/auth/bot-token?token=` needs no auth and answers `{ tokens: [ ... ] }`. When the
 * answer holds several entries, the one whose `tokenPrefix` starts the token wins; a lone entry
 * is taken as is; any other shape is treated as not found rather than guessed at.
 */
export async function lookupBotToken(token: string): Promise<AltstreamBotToken | null> {
  let body: unknown;
  try {
    body = await getJson("/api/v2/auth/bot-token", { params: { token } });
  } catch (error) {
    if (error instanceof AltstreamApiError && (error.kind === "not_found" || error.kind === "unauthorized")) {
      return null;
    }
    throw error;
  }

  const tokens = asRecord(body).tokens;
  if (!Array.isArray(tokens) || tokens.length === 0) return null;

  const prefixOf = (entry: unknown): string => (asString(asRecord(entry).tokenPrefix) || "").replace(/[….]+$/, "");
  const match = tokens.find((entry) => {
    const prefix = prefixOf(entry);
    return prefix !== "" && token.startsWith(prefix);
  }) ?? (tokens.length === 1 ? tokens[0] : null);
  if (!match) return null;

  const entry = asRecord(match);
  const id = asString(entry.id);
  const channel = asString(entry.channel);
  if (!id || !channel) throw new AltstreamApiError("bad_response");

  return {
    id,
    channel: channel.toLowerCase(),
    botName: asString(entry.botName),
    tokenPrefix: asString(entry.tokenPrefix),
    createdById: asString(entry.createdById),
    createdAt: asString(entry.createdAt),
    revokedAt: asString(entry.revokedAt),
  };
}

// ─── Users ───────────────────────────────────────────────────────────────────

export interface AltstreamUser {
  /** The stable user id, for example "usr_94820194". */
  id: string;
  displayName: string;
  channelName: string | null;
  roles: Record<string, boolean>;
}

/** `GET /api/v2/users/{username}`, called with a bot token. */
export async function getUser(username: string, botToken: string): Promise<AltstreamUser> {
  const body = asRecord(await getJson(`/api/v2/users/${encodeURIComponent(username)}`, { bearer: botToken }));
  const id = asString(body.id);
  if (!id) throw new AltstreamApiError("bad_response");

  const roles: Record<string, boolean> = {};
  for (const [key, value] of Object.entries(asRecord(body.roles))) {
    if (typeof value === "boolean") roles[key] = value;
  }

  return {
    id,
    displayName: asString(body.displayName) || username,
    channelName: asString(body.channelName),
    roles,
  };
}

// ─── Rewards ─────────────────────────────────────────────────────────────────

export interface AltstreamReward {
  id: string;
  name: string;
  cost: number | null;
}

/**
 * `GET /api/v1/channels/{username}/rewards`, public. The field names are not confirmed, so the
 * name is read from `name` or `title`, and the list from `data.rewards` or `rewards`.
 */
export async function listChannelRewards(username: string): Promise<AltstreamReward[]> {
  const body = asRecord(await getJson(`/api/v1/channels/${encodeURIComponent(username)}/rewards`));
  const data = asRecord(body.data);
  const list = Array.isArray(data.rewards) ? data.rewards : Array.isArray(body.rewards) ? body.rewards : null;
  if (!list) throw new AltstreamApiError("bad_response");

  const rewards: AltstreamReward[] = [];
  for (const raw of list) {
    const entry = asRecord(raw);
    const rawId = entry.id;
    const id = typeof rawId === "number" ? String(rawId) : asString(rawId);
    const name = asString(entry.name) || asString(entry.title);
    if (!id || !name) continue;
    const cost = typeof entry.cost === "number" && Number.isFinite(entry.cost) ? entry.cost : null;
    rewards.push({ id, name, cost });
  }
  return rewards;
}
