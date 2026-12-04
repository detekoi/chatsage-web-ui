/**
 * Auth status router
 * Endpoints for checking and refreshing authentication status
 */

import { Router, Response } from "express";
import { logger } from "@/config/logger";
import { AuthenticatedRequest } from "@/auth/jwt.middleware";
import { getValidTwitchTokenForUser, clearUserTokens } from "@/tokens";
import { needsReAuth } from "@/utils/errors";
import { channelPlatform } from "@/utils/channelKey";
import { PLATFORM_TWITCH, platformCapabilities, platformDisplayName } from "@/utils/platform";
import { requireTwitchSession } from "@/auth/platform.middleware";
import { checkAltstreamSession } from "@/altstream/session";
import { tr } from "@/i18n";

const router = Router();

/**
 * GET /api/auth/status
 * Check authentication status for the current user.
 *
 * Every response also carries `platform` and `capabilities` (see
 * utils/platform) so the dashboard can hide the cards a platform lacks.
 * A non-Twitch session has no Twitch token. An AltStream session is checked against
 * its stored bot token instead (cached five minutes): a removed token answers 401
 * with `code: altstream_token_revoked`, and the dashboard signs the user out.
 */
router.get("/status", async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userLogin = req.user.login;
  const platform = channelPlatform(req.user);
  const capabilities = platformCapabilities(platform);

  logger.info("Checking auth status", { userLogin, platform });

  if (platform !== PLATFORM_TWITCH) {
    // The session token is only as good as the bot token behind it: check that it still works.
    let state: Awaited<ReturnType<typeof checkAltstreamSession>>;
    try {
      state = await checkAltstreamSession(req.user.userId);
    } catch (error) {
      logger.error("Error re-checking the AltStream bot token", { userLogin, error: (error as Error).message });
      res.status(500).json({
        success: false,
        platform,
        capabilities,
        message: tr(req, "api.authStatus.ErrorValidatingAltstreamToken", {}, "Error checking your AltStream bot token."),
      });
      return;
    }

    if (state === "missing" || state === "revoked") {
      // 401 is what ends a session: the dashboard signs the user out and explains why.
      res.status(401).json({
        success: false,
        isAuthenticated: false,
        needsReAuth: true,
        code: state === "revoked" ? "altstream_token_revoked" : "altstream_token_missing",
        platform,
        capabilities,
        message: state === "revoked" ?
          tr(req, "api.authStatus.AltstreamTokenRemoved", {}, "Your bot token was removed in AltStream. Create a new token, then sign in again.") :
          tr(req, "api.authStatus.AltstreamTokenMissing", {}, "No AltStream bot token is saved for this channel. Sign in again with a bot token."),
      });
      return;
    }

    res.json({
      success: true,
      isAuthenticated: true,
      needsReAuth: false,
      // False when AltStream could not be reached, so the check did not run.
      tokenChecked: state === "ok",
      platform,
      capabilities,
      message: tr(
        req,
        "api.authStatus.PlatformSessionValid",
        { platform: platformDisplayName(platform) },
        `${platformDisplayName(platform)} session is valid`,
      ),
    });
    return;
  }

  try {
    await getValidTwitchTokenForUser(req.user.userId);

    res.json({
      success: true,
      isAuthenticated: true,
      needsReAuth: false,
      platform,
      capabilities,
      message: tr(req, "api.authStatus.TwitchAuthenticationValid", {}, "Twitch authentication is valid"),
    });
  } catch (error) {
    logger.error("Error getting valid token", {
      userLogin,
      error: (error as Error).message,
    });

    const requiresReAuth = needsReAuth(error);

    res.status(403).json({
      success: false,
      isAuthenticated: true,
      needsReAuth: requiresReAuth,
      platform,
      capabilities,
      message: requiresReAuth
        ? tr(req, "api.bot.TwitchAuthenticationRequiredRe", {}, "Twitch authentication required. Please re-authenticate with Twitch.")
        : tr(req, "api.authStatus.ErrorValidatingTwitchAuthentication", {}, "Error validating Twitch authentication."),
    });
  }
});

/**
 * POST /api/auth/refresh
 * Force a Twitch token refresh for the current user. Twitch sessions only.
 */
router.post("/refresh", requireTwitchSession, async (req: AuthenticatedRequest, res: Response): Promise<void> => {
  const userLogin = req.user.login;

  logger.info("Forcing token refresh", { userLogin });

  try {
    // Clear cached tokens first
    await clearUserTokens(req.user.userId, "Manual refresh requested by user");

    // Get a fresh token (this will trigger refresh)
    const accessToken = await getValidTwitchTokenForUser(req.user.userId);

    if (!accessToken) {
      throw new Error("Failed to obtain access token after refresh");
    }

    logger.info("Successfully refreshed token", { userLogin });

    res.json({
      success: true,
      message: tr(req, "api.authStatus.TwitchAuthenticationSuccessfullyRefreshed", {}, "Twitch authentication successfully refreshed"),
    });
  } catch (error) {
    logger.error("Error refreshing token", {
      userLogin,
      error: (error as Error).message,
    });

    const requiresReAuth = needsReAuth(error);

    res.status(403).json({
      success: false,
      needsReAuth: requiresReAuth,
      message: requiresReAuth
        ? tr(req, "api.authStatus.TwitchReauthenticationRequiredLogIn", {}, "Twitch re-authentication required. Please log in with Twitch again.")
        : tr(req, "api.authStatus.ErrorRefreshingTwitchAuthentication", {}, "Error refreshing Twitch authentication."),
    });
  }
});

export default router;
