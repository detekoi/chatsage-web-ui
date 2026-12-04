/**
 * Internal ads router
 * Endpoints for bot to fetch ad schedule information
 */

import { Router, Request, Response } from "express";
import axios from "axios";
import { getDb } from "@/config/database";
import { TWITCH_CLIENT_ID, CHANNELS_COLLECTION } from "@/config/constants";
import { logger } from "@/config/logger";
import { getValidTwitchTokenForUser } from "@/tokens";
import { sanitizeChannelLogin } from "@/utils/validation";
import { PLATFORM_TWITCH, platformOf } from "@/utils/platform";
import { sendInternalPlatformUnsupported } from "@/auth/platform.middleware";

const router = Router();

/**
 * GET /internal/ads/schedule?channel=<channelLogin>
 * Get ad schedule for a channel (bot internal use only)
 */
router.get("/schedule", async (req: Request, res: Response) => {
  try {
    const channelLoginRaw = req.query.channel;

    if (!channelLoginRaw) {
      logger.error("Missing channel parameter");
      return res.status(400).json({
        success: false,
        message: "Missing channel parameter",
      });
    }

    // Ad schedules come from Twitch. An AltStream channel name ("as:<login>")
    // is refused here rather than sanitized into a Twitch login.
    const requestedPlatform = platformOf(channelLoginRaw);
    if (requestedPlatform !== PLATFORM_TWITCH) {
      return sendInternalPlatformUnsupported(res, requestedPlatform);
    }

    // Sanitize and validate channel login
    let channelLogin: string;
    try {
      channelLogin = sanitizeChannelLogin(channelLoginRaw);
    } catch (error) {
      logger.error("Invalid channel parameter", {
        error: (error as Error).message,
      });
      return res.status(400).json({
        success: false,
        message: "Invalid channel parameter",
      });
    }

    logger.info("Fetching ad schedule", { channelLogin });

    const db = getDb();

    // Find user by channel name and get valid access token. `channelName` is a
    // bare login on both platforms, so an AltStream channel with the same login
    // matches too: take the Twitch document (a bare numeric ID), not the first hit.
    const channelsSnapshot = await db.collection(CHANNELS_COLLECTION)
      .where("channelName", "==", channelLogin).get();
    const twitchDocs = channelsSnapshot.docs.filter((doc) => platformOf(doc.id) === PLATFORM_TWITCH);

    if (twitchDocs.length === 0) {
      logger.error("Channel not found in Firestore", { channelLogin });
      return res.status(404).json({
        success: false,
        message: "User not found or missing Twitch user ID",
      });
    }

    const userId = twitchDocs[0].id;
    const accessToken = await getValidTwitchTokenForUser(userId);

    logger.debug("Calling Twitch API for ad schedule", {
      channelLogin,
      broadcasterId: userId,
    });

    // Call Twitch API
    const response = await axios.get("https://api.twitch.tv/helix/channels/ads", {
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Client-ID": TWITCH_CLIENT_ID,
      },
      params: { broadcaster_id: String(userId) },
      timeout: 15000,
    });

    logger.info("Twitch API response received", {
      channelLogin,
      hasData: !!response.data,
    });

    res.json({
      success: true,
      data: response.data,
    });
  } catch (error) {
    const err = error as {
      response?: {
        status?: number;
        data?: unknown;
      };
      message: string;
      stack?: string;
    };

    const channelLogin = (req.query?.channel || "unknown").toString().toLowerCase();

    logger.error("Error fetching ad schedule", {
      channelLogin,
      message: err.message,
      twitchApiError: err.response?.data,
      status: err.response?.status,
      stack: err.stack,
    });

    const statusCode = err.response?.status || 500;
    res.status(statusCode).json({
      success: false,
      message: err.message,
      details: err.response?.data,
    });
  }
});

export default router;
