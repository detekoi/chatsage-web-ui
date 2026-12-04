/**
 * Platform gates for routes.
 *
 * A route that calls Twitch (a token refresh, Helix, EventSub, moderators)
 * must not run for an AltStream session: it would send an "as:" ID to Twitch.
 * The gate answers 403 with the error code `platform_unsupported` instead, so
 * the dashboard can tell "this feature is not on your platform" apart from a
 * login problem. Routes that only read and write Firestore channel documents
 * need no gate; they work for either platform through the key helpers.
 */

import { Request, Response, NextFunction, RequestHandler } from "express";
import { tr } from "@/i18n";
import { channelPlatform } from "@/utils/channelKey";
import {
  Capability,
  Platform,
  PLATFORM_ALTSTREAM,
  PLATFORM_TWITCH,
  platformCapabilities,
  platformDisplayName,
} from "@/utils/platform";

export const PLATFORM_UNSUPPORTED = "platform_unsupported";

type SessionRequest = Request & { user?: { userId?: string; platform?: Platform } };

/** The platform of the request's session. No session or no claim means Twitch. */
export function sessionPlatform(req: Request): Platform {
  const user = (req as SessionRequest).user;
  return user ? channelPlatform({ userId: user.userId as string, platform: user.platform }) : PLATFORM_TWITCH;
}

/** True when the session's platform has the capability. */
export function sessionHasCapability(req: Request, capability: Capability): boolean {
  return platformCapabilities(sessionPlatform(req))[capability];
}

/** Answers 403 `platform_unsupported`. Call it and return. */
export function sendPlatformUnsupported(req: Request, res: Response, feature?: string): Response {
  const platform = sessionPlatform(req);
  return res.status(403).json({
    success: false,
    code: PLATFORM_UNSUPPORTED,
    platform,
    ...(feature ? { feature } : {}),
    message: tr(
      req,
      "api.platform.Unsupported",
      { platform: platformDisplayName(platform) },
      `This feature is not available for ${platformDisplayName(platform)} channels.`,
    ),
  });
}

/**
 * Middleware: lets only a Twitch session through. Mount it on a router or a
 * single route that talks to Twitch.
 */
export const requireTwitchSession: RequestHandler = (req: Request, res: Response, next: NextFunction) => {
  if (sessionPlatform(req) !== PLATFORM_TWITCH) {
    sendPlatformUnsupported(req, res);
    return;
  }
  next();
};

/**
 * Middleware factory: an AltStream session is answered by `handler`; any other session goes on to
 * the next handler (the Twitch one). Lets one route serve both platforms with separate code.
 */
export function forAltstreamSession(handler: RequestHandler): RequestHandler {
  return (req: Request, res: Response, next: NextFunction) => {
    if (sessionPlatform(req) === PLATFORM_ALTSTREAM) {
      return handler(req, res, next);
    }
    next();
  };
}

/** Middleware: lets only an AltStream session through. */
export const requireAltstreamSession: RequestHandler = (req: Request, res: Response, next: NextFunction) => {
  if (sessionPlatform(req) !== PLATFORM_ALTSTREAM) {
    sendPlatformUnsupported(req, res);
    return;
  }
  next();
};

/** Middleware factory: lets a session through only when its platform has the capability. */
export function requireCapability(capability: Capability): RequestHandler {
  return (req: Request, res: Response, next: NextFunction) => {
    if (!sessionHasCapability(req, capability)) {
      sendPlatformUnsupported(req, res, capability);
      return;
    }
    next();
  };
}

/**
 * Answers 400 `platform_unsupported` to the bot on an internal route. The bot
 * sent an identifier from a platform the route cannot serve. Not localized: the
 * caller is a service.
 */
export function sendInternalPlatformUnsupported(res: Response, platform: Platform): Response {
  return res.status(400).json({
    success: false,
    code: PLATFORM_UNSUPPORTED,
    platform,
    message: `This endpoint only serves Twitch channels, not ${platformDisplayName(platform)}.`,
  });
}
