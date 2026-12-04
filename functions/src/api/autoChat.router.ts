/**
 * Auto-chat router
 * Endpoints for managing auto-chat configuration.
 * Documents: autoChatConfigs/{broadcasterId}, keyed by broadcaster ID, not
 * login (see utils/channelKey). `channelName` is stored for readability only.
 */

import { Router, Response } from "express";
import { getDb } from "@/config/database";
import { AUTO_CHAT_COLLECTION, AUTO_CHAT_MODES, DEFAULT_AUTO_CHAT_CONFIG } from "@/config/constants";
import { logger } from "@/config/logger";
import { AuthenticatedRequest } from "@/auth/jwt.middleware";
import { validateMode } from "@/utils/validation";
import { channelDocKey } from "@/utils/channelKey";
import { ensureAdBreakSubscription } from "@/twitch";
import { tr } from "@/i18n";
import { sessionHasCapability, sendPlatformUnsupported } from "@/auth/platform.middleware";

const router = Router();

/**
 * GET /api/auto-chat
 * Get auto-chat configuration for the authenticated user's channel
 */
router.get("/", async (req: AuthenticatedRequest, res: Response) => {
  const channelLogin = req.user.login;
  const channelKey = channelDocKey(req.user);
  const db = getDb();

  try {
    const docRef = db.collection(AUTO_CHAT_COLLECTION).doc(channelKey);
    const snap = await docRef.get();

    const defaultCfg = DEFAULT_AUTO_CHAT_CONFIG;
    const cfg = snap.exists ? { ...defaultCfg, ...snap.data() } : defaultCfg;

    res.json({
      success: true,
      config: {
        mode: cfg.mode || "off",
        categories: {
          greetings: cfg.categories?.greetings !== false,
          facts: cfg.categories?.facts !== false,
          questions: cfg.categories?.questions !== false,
          follows: cfg.categories?.follows !== false,
          subscriptions: cfg.categories?.subscriptions !== false,
          raids: cfg.categories?.raids !== false,
          ads: cfg.categories?.ads === true,
        },
      },
    });
  } catch (error) {
    logger.error("Error fetching auto-chat config", {
      channelLogin,
      error: (error as Error).message,
    });
    res.status(500).json({
      success: false,
      message: tr(req, "api.autoChat.FailedLoadAutoChat", {}, "Failed to load auto-chat config"),
    });
  }
});

/**
 * POST /api/auto-chat
 * Update auto-chat configuration (partial updates supported)
 */
router.post("/", async (req: AuthenticatedRequest, res: Response) => {
  const channelLogin = req.user.login;
  const channelKey = channelDocKey(req.user);
  const db = getDb();

  try {
    const body = req.body || {};
    const inputCategories = body.categories && typeof body.categories === "object" ? body.categories : {};

    // Fetch existing config first to merge with
    const docRef = db.collection(AUTO_CHAT_COLLECTION).doc(channelKey);
    const existingSnap = await docRef.get();
    const existingData = existingSnap.exists ? existingSnap.data() : {};
    const existingCategories = existingData?.categories || {};

    // Start with existing categories, then override only what was sent
    const mergedCategories: Record<string, boolean> = {
      greetings: existingCategories.greetings !== false,
      facts: existingCategories.facts !== false,
      questions: existingCategories.questions !== false,
      follows: existingCategories.follows !== false,
      subscriptions: existingCategories.subscriptions !== false,
      raids: existingCategories.raids !== false,
      ads: existingCategories.ads === true,
    };

    // Override only the categories that were explicitly sent
    if (typeof inputCategories.greetings === "boolean") {
      mergedCategories.greetings = inputCategories.greetings;
    }
    if (typeof inputCategories.facts === "boolean") {
      mergedCategories.facts = inputCategories.facts;
    }
    if (typeof inputCategories.questions === "boolean") {
      mergedCategories.questions = inputCategories.questions;
    }
    if (typeof inputCategories.follows === "boolean") {
      mergedCategories.follows = inputCategories.follows;
    }
    if (typeof inputCategories.subscriptions === "boolean") {
      mergedCategories.subscriptions = inputCategories.subscriptions;
    }
    if (typeof inputCategories.raids === "boolean") {
      mergedCategories.raids = inputCategories.raids;
    }
    // Ad notifications need Twitch. The dashboard sends `ads: false` with each save, so `false`
    // is accepted and ignored on a platform with no ads, and only `true` is refused.
    const canUseAds = sessionHasCapability(req, "ads");
    if (inputCategories.ads === true && !canUseAds) {
      return sendPlatformUnsupported(req, res, "ads");
    }
    const adsChanged = canUseAds && typeof inputCategories.ads === "boolean";
    if (adsChanged) {
      mergedCategories.ads = inputCategories.ads;
    } else if (!canUseAds) {
      mergedCategories.ads = false;
    }

    // Determine mode: use provided value, or keep existing, or default to "off"
    let mode = existingData?.mode || "off";
    if (typeof body.mode === "string" && body.mode.trim() !== "") {
      try {
        mode = validateMode(body.mode.toLowerCase(), AUTO_CHAT_MODES);
      } catch (error) {
        logger.warn("Rejected auto-chat mode", { error: (error as Error).message });
        return res.status(400).json({
          success: false,
          message: tr(req, "api.autoChat.InvalidMode", {
            mode: body.mode.toLowerCase().trim(),
            modes: AUTO_CHAT_MODES.join(", "),
          }, `Invalid mode: ${body.mode.toLowerCase().trim()}. Must be one of: ${AUTO_CHAT_MODES.join(", ")}`),
        });
      }
    }

    const updates = {
      channelName: channelLogin,
      updatedAt: new Date(),
      mode,
      categories: mergedCategories,
    };

    await docRef.set(updates, { merge: true });

    logger.info("Auto-chat config updated", {
      channelLogin,
      mode,
      categories: mergedCategories,
    });

    // Handle EventSub subscription for ads if ads setting was changed
    if (adsChanged) {
      try {
        await ensureAdBreakSubscription(channelKey, inputCategories.ads);
      } catch (subErr) {
        logger.warn("EventSub subscription warning", {
          channelLogin,
          error: (subErr as Error).message,
        });
        // Don't fail the request if EventSub setup fails
      }
    }

    res.json({
      success: true,
      config: {
        mode: updates.mode,
        categories: updates.categories,
      },
    });
  } catch (error) {
    logger.error("Error saving auto-chat config", {
      channelLogin,
      error: (error as Error).message,
    });
    res.status(500).json({
      success: false,
      message: tr(req, "api.autoChat.FailedSaveAutoChat", {}, "Failed to save auto-chat config"),
    });
  }
});

export default router;
