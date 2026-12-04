/**
 * Import from Twitch (AltStream sessions only).
 *
 *   GET  /api/import/twitch        { success, imported, at }   has this channel imported already?
 *   POST /api/import/twitch/start  { success, url }            the address that starts the Twitch login
 *
 * The copy itself runs in the OAuth callback (auth/oauth.router.ts). It runs when someone has
 * signed in with Twitch in the same browser session that holds the AltStream import ticket. That
 * is all the flow proves. See altstream/importTwitch.ts for what is copied.
 */

import { Router, Response } from "express";
import { getDb } from "@/config/database";
import { CHANNELS_COLLECTION, FRONTEND_URL_CONFIG } from "@/config/constants";
import { logger } from "@/config/logger";
import { tr } from "@/i18n";
import { AuthenticatedRequest } from "@/auth/jwt.middleware";
import { requireAltstreamSession } from "@/auth/platform.middleware";
import { createImportTicket } from "@/auth/importTicket";

const router = Router();

router.use(requireAltstreamSession);

router.get("/twitch", async (req: AuthenticatedRequest, res: Response) => {
  try {
    const snap = await getDb().collection(CHANNELS_COLLECTION).doc(req.user.userId).get();
    const imported = snap.exists ? snap.data()?.importedFromTwitch : null;
    const at = imported?.at && typeof imported.at.toDate === "function" ? imported.at.toDate().toISOString() : null;
    return res.json({ success: true, imported: !!imported, at });
  } catch (error) {
    logger.error("Error reading the import state", { channel: req.user.login, error: (error as Error).message });
    return res.status(500).json({
      success: false,
      message: tr(req, "api.import.FailedLoadState", {}, "Failed to load the import state"),
    });
  }
});

router.post("/twitch/start", async (req: AuthenticatedRequest, res: Response) => {
  try {
    const snap = await getDb().collection(CHANNELS_COLLECTION).doc(req.user.userId).get();
    if (!snap.exists) {
      return res.status(403).json({
        success: false,
        code: "not_authorized",
        message: tr(req, "api.bot.ChannelNotOnAllow", {}, "Your channel is not on the allow-list. Contact me for access: https://parfaitfair.com/#contact"),
      });
    }
    if (snap.data()?.importedFromTwitch) {
      return res.status(409).json({
        success: false,
        code: "already_imported",
        message: tr(req, "api.import.AlreadyImported", {}, "You already imported a Twitch channel into this channel."),
      });
    }

    // The same origin as sign-in: the OAuth state cookie is host-only (see CLAUDE.md).
    const url = new URL("/auth/twitch", FRONTEND_URL_CONFIG);
    url.searchParams.set("intent", "import");
    url.searchParams.set("ticket", createImportTicket(req.user.userId));
    return res.json({ success: true, url: url.toString() });
  } catch (error) {
    logger.error("Error starting the Twitch import", { channel: req.user.login, error: (error as Error).message });
    return res.status(500).json({
      success: false,
      message: tr(req, "api.import.FailedStart", {}, "Could not start the import. Please try again."),
    });
  }
});

export default router;
