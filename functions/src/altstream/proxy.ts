/**
 * The AltStream chat proxy. It holds the chat connection for each channel and pushes events to
 * the bot, so a bot that is scaled to zero still wakes up. This module registers and removes a
 * channel's subscription.
 *
 *   PUT    {ALTSTREAM_PROXY_URL}/altstream/subscriptions/sage/{login}   body { botToken }
 *   DELETE {ALTSTREAM_PROXY_URL}/altstream/subscriptions/sage/{login}
 *
 * Both carry `X-Wildcat-Admin-Secret`. When the URL or the secret is not configured (local
 * development) the call is skipped with a warning and reported as `skipped`, which callers treat
 * as success. The bot token is sent in the body only and is never logged.
 */

import axios from "axios";
import {
  ALTSTREAM_PROXY_URL,
  ALTSTREAM_PROXY_ADMIN_SECRET,
  ALTSTREAM_PROXY_ADMIN_SECRET_NAME,
} from "@/config/constants";
import { logger } from "@/config/logger";
import { getSecret } from "@/utils/secrets";

export const PROXY_TIMEOUT_MS = 10_000;

export interface ProxyResult {
  /** True when the proxy accepted the call, or when there is no proxy configured. */
  ok: boolean;
  /** True when nothing was sent because the proxy is not configured. */
  skipped?: boolean;
  /** A short reason, safe to log. */
  error?: string;
}

async function adminSecret(): Promise<string> {
  if (ALTSTREAM_PROXY_ADMIN_SECRET_NAME) {
    return (await getSecret(ALTSTREAM_PROXY_ADMIN_SECRET_NAME)).trim();
  }
  return ALTSTREAM_PROXY_ADMIN_SECRET.trim();
}

async function callProxy(method: "PUT" | "DELETE", login: string, body?: { botToken: string }): Promise<ProxyResult> {
  if (!ALTSTREAM_PROXY_URL) {
    logger.warn("ALTSTREAM_PROXY_URL is not set; skipping the AltStream proxy call", { method, login });
    return { ok: true, skipped: true };
  }

  let secret: string;
  try {
    secret = await adminSecret();
  } catch (error) {
    logger.error("Could not read the AltStream proxy admin secret", { error: (error as Error).message });
    return { ok: false, error: "secret_unavailable" };
  }
  if (!secret) {
    logger.warn("The AltStream proxy admin secret is not set; skipping the AltStream proxy call", { method, login });
    return { ok: true, skipped: true };
  }

  try {
    const response = await axios.request({
      method,
      url: `${ALTSTREAM_PROXY_URL.replace(/\/+$/, "")}/altstream/subscriptions/sage/${encodeURIComponent(login)}`,
      headers: { "X-Wildcat-Admin-Secret": secret, "Content-Type": "application/json" },
      ...(body ? { data: body } : {}),
      timeout: PROXY_TIMEOUT_MS,
      validateStatus: () => true,
    });

    // DELETE of a subscription that is already gone is fine.
    if ((response.status >= 200 && response.status < 300) || (method === "DELETE" && response.status === 404)) {
      return { ok: true };
    }
    logger.error("AltStream proxy refused the call", { method, login, status: response.status });
    return { ok: false, error: `status_${response.status}` };
  } catch (error) {
    // Never log the error object: it can carry the request body.
    logger.error("AltStream proxy call failed", { method, login, code: (error as { code?: string }).code });
    return { ok: false, error: "unreachable" };
  }
}

/** Registers (or replaces) the channel's chat subscription. */
export function registerSubscription(login: string, botToken: string): Promise<ProxyResult> {
  return callProxy("PUT", login, { botToken });
}

/** Removes the channel's chat subscription. */
export function removeSubscription(login: string): Promise<ProxyResult> {
  return callProxy("DELETE", login);
}
