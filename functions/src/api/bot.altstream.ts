/**
 * AltStream branches of POST /api/bot/add and POST /api/bot/remove.
 *
 * "The bot is on" for an AltStream channel means two things at once: `isActive` on
 * managedChannels/as:<id>, and a chat subscription at the AltStream proxy that pushes the
 * channel's events to the bot. These handlers keep the two in step.
 *
 *   add:    register the proxy subscription first, then set isActive. If the proxy refuses, the
 *           channel stays off and the answer is 502 `altstream_proxy_failed`, so nothing is left
 *           half on.
 *   remove: set isActive false first (the bot stops acting on the channel at once, as for
 *           Twitch), then remove the proxy subscription. If that fails the answer is still a
 *           success with `proxyTeardown: "failed"` and the document is flagged
 *           `proxyTeardownPending`, the same shape as the Twitch EventSub teardown. isActive stays
 *           false, so the state the user sees is the true one.
 *
 * With no proxy configured (local development) the proxy step is skipped with a warning.
 */

import { Response } from "express";
import { getDb, FieldValue } from "@/config/database";
import { CHANNELS_COLLECTION } from "@/config/constants";
import { logger } from "@/config/logger";
import { tr } from "@/i18n";
import { AuthenticatedRequest } from "@/auth/jwt.middleware";
import { platformFieldsFor } from "@/utils/channelKey";
import { getAltstreamCredential } from "@/altstream/credentials";
import { registerSubscription, removeSubscription } from "@/altstream/proxy";

export async function addAltstreamBot(req: AuthenticatedRequest, res: Response) {
  const channelLogin = req.user.login;
  const userId = req.user.userId;
  const db = getDb();

  try {
    const docRef = db.collection(CHANNELS_COLLECTION).doc(userId);

    // Defense-in-depth: the document exists only for an approved channel.
    const existingDoc = await docRef.get();
    if (!existingDoc.exists) {
      logger.warn("AltStream channel not approved in Firestore", { channelLogin, userId });
      return res.status(403).json({
        success: false,
        code: "not_authorized",
        message: tr(req, "api.bot.ChannelNotOnAllow", {}, "Your channel is not on the allow-list. Contact me for access: https://parfaitfair.com/#contact"),
      });
    }

    const credential = await getAltstreamCredential(db, userId);
    if (!credential) {
      return res.status(409).json({
        success: false,
        code: "altstream_token_missing",
        message: tr(req, "api.authStatus.AltstreamTokenMissing", {}, "No AltStream bot token is saved for this channel. Sign in again with a bot token."),
      });
    }

    const proxy = await registerSubscription(channelLogin, credential.botToken);
    if (!proxy.ok) {
      return res.status(502).json({
        success: false,
        code: "altstream_proxy_failed",
        isActive: existingDoc.data()?.isActive === true,
        message: tr(req, "api.bot.AltstreamProxyFailedAdd", {}, "The bot could not connect to your AltStream chat. Wait one minute, then try again."),
      });
    }

    await docRef.set(
      {
        ...platformFieldsFor(req.user),
        channelName: channelLogin,
        isActive: true,
        addedAt: FieldValue.serverTimestamp(),
        proxyTeardownPending: false,
      },
      { merge: true },
    );

    logger.info("AltStream channel activated", { channelLogin, proxySkipped: proxy.skipped === true });

    return res.json({
      success: true,
      message: tr(req, "api.bot.BotSuccessfullyAdded", { channelLogin }, `Bot successfully added to ${channelLogin}.`),
      isActive: true,
      proxyStatus: proxy.skipped ? "skipped" : "registered",
    });
  } catch (error) {
    logger.error("Error adding bot to AltStream channel", { channelLogin, error: (error as Error).message });
    return res.status(500).json({
      success: false,
      message: tr(req, "api.bot.FailedAddBotTry", {}, "Failed to add bot. Please try again."),
    });
  }
}

export async function removeAltstreamBot(req: AuthenticatedRequest, res: Response) {
  const channelLogin = req.user.login;
  const userId = req.user.userId;
  const db = getDb();

  try {
    const docRef = db.collection(CHANNELS_COLLECTION).doc(userId);
    const docSnap = await docRef.get();

    if (!docSnap.exists) {
      return res.json({
        success: true,
        message: tr(req, "api.bot.NoActiveBotFound", { channelLogin }, `No active bot found for ${channelLogin}.`),
      });
    }

    // Deactivate first, so the bot stops acting on the channel even if the proxy call fails.
    await docRef.update({ isActive: false, removedAt: FieldValue.serverTimestamp() });
    logger.info("AltStream channel deactivated", { channelLogin });

    const proxy = await removeSubscription(channelLogin);
    await docRef.update(proxy.ok ?
      { proxyTeardownPending: false, proxyTeardownAt: FieldValue.serverTimestamp() } :
      { proxyTeardownPending: true, proxyTeardownFailedAt: FieldValue.serverTimestamp() },
    ).catch(() => undefined);

    return res.json({
      success: true,
      isActive: false,
      message: proxy.ok ?
        tr(req, "api.bot.BotSuccessfullyRemovedFrom", { channelLogin }, `Bot successfully removed from ${channelLogin}.`) :
        tr(req, "api.bot.AltstreamProxyFailedRemove", { channelLogin }, `The bot is off in ${channelLogin}, but the chat connection did not close. Select Remove again later.`),
      proxyTeardown: proxy.ok ? (proxy.skipped ? "skipped" : "removed") : "failed",
    });
  } catch (error) {
    logger.error("Error removing bot from AltStream channel", { channelLogin, error: (error as Error).message });
    return res.status(500).json({
      success: false,
      message: tr(req, "api.bot.FailedRemoveBotTry", {}, "Failed to remove bot. Please try again."),
    });
  }
}
