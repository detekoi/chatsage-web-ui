/**
 * AltStream sign-in router.
 *
 * POST /auth/altstream/token  { token }
 *
 * The streamer pastes a bot token that they made in AltStream. The provider checks it (see
 * ./altstream.provider), then this route runs the steps every platform shares, in order:
 *
 *   1. allow-list: managedChannels/as:<id> must exist, or altstreamApprovals/<login> must (an
 *      admin makes that one before the id is known); the first sign-in then creates the managed
 *      channel document and deletes the approval, so an approval works one time. Otherwise the answer is `not_authorized`, as for Twitch.
 *   2. keep the token at users/{as:id}/private/altstream (the chatbot reads it), only after step 1.
 *   3. issue the session. The session token is in the JSON answer: it travels in the response
 *      body of a POST that only our own page can read (CORS), never in a URL, so the one-time
 *      code hand-off that the Twitch redirect needs is not needed here.
 *
 * Posture: JSON body only (a cross-site form post cannot send it without a CORS preflight, which
 * the allow-list refuses), strict per-IP and service-wide rate limits (mounted in index.ts), and
 * the token is never logged.
 */

import { Router, Request, Response } from "express";
import { getDb, FieldValue } from "@/config/database";
import { ALTSTREAM_APPROVALS_COLLECTION } from "@/config/constants";
import { logger } from "@/config/logger";
import { tr } from "@/i18n";
import { platformFieldsFor } from "@/utils/channelKey";
import { storeAltstreamCredential, getAltstreamCredential } from "@/altstream/credentials";
import { registerSubscription } from "@/altstream/proxy";
import { altstreamAuthProvider } from "./altstream.provider";
import { AuthProviderError, AuthFailureCode, managedChannelRef, issueSessionToken } from "./provider";

const router = Router();

function failureMessage(req: Request, code: AuthFailureCode): string {
  switch (code) {
  case "malformed_token":
    return tr(req, "api.auth.AltstreamTokenMalformed", {}, "That does not look like an AltStream bot token. Copy the whole token. It starts with as_bot_.");
  case "token_not_found":
    return tr(req, "api.auth.AltstreamTokenNotFound", {}, "AltStream does not know this bot token. Check the token, or create a new one.");
  case "token_revoked":
    return tr(req, "api.auth.AltstreamTokenRevoked", {}, "This bot token was removed in AltStream. Create a new token, then paste it here.");
  case "token_not_owner":
    return tr(req, "api.auth.AltstreamTokenNotOwner", {}, "Only the channel owner can sign in. Create the bot token with your own AltStream account.");
  case "invalid_channel":
    return tr(req, "api.auth.AltstreamInvalidChannel", {}, "This bot token belongs to a channel that this service cannot use.");
  case "altstream_rate_limited":
    return tr(req, "api.auth.AltstreamBusy", {}, "AltStream is busy. Wait one minute, then try again.");
  default:
    return tr(req, "api.auth.AltstreamUnavailable", {}, "AltStream did not answer. Wait one minute, then try again.");
  }
}

router.post("/token", async (req: Request, res: Response) => {
  // Only a JSON body. Nothing else can reach this route from another site.
  if (!req.is("application/json")) {
    return res.status(415).json({
      success: false,
      code: "malformed_token",
      message: failureMessage(req, "malformed_token"),
    });
  }

  const token = (req.body ?? {}).token;

  try {
    const identity = await altstreamAuthProvider.verify({ token });

    const db = getDb();
    const channelRef = managedChannelRef(db, identity);
    // The check and the first write run in one transaction. The first sign-in uses the approval
    // up: it creates the channel and deletes the approval together. An admin can then revoke a
    // channel by deleting its managedChannels document, and a login that changes hands does not
    // carry an old approval to its new owner.
    const approvalRef = db.collection(ALTSTREAM_APPROVALS_COLLECTION).doc(identity.userLogin);
    const { approved, wasActive } = await db.runTransaction(async (tx) => {
      const existing = await tx.get(channelRef);
      if (existing.exists) {
        // Update only. The channel stays as the admin and the dashboard left it.
        tx.set(
          channelRef,
          {
            ...platformFieldsFor(identity),
            channelName: identity.userLogin,
            displayName: identity.displayName,
            lastLoginAt: FieldValue.serverTimestamp(),
          },
          { merge: true },
        );
        return { approved: true, wasActive: existing.data()?.isActive === true };
      }

      // Approvals are made before the id is known, so they are keyed by login.
      const approval = await tx.get(approvalRef);
      if (!approval.exists) return { approved: false, wasActive: false };

      tx.set(channelRef, {
        ...platformFieldsFor(identity),
        channelName: identity.userLogin,
        displayName: identity.displayName,
        isActive: false,
        createdAt: FieldValue.serverTimestamp(),
        lastLoginAt: FieldValue.serverTimestamp(),
      });
      tx.delete(approvalRef);
      return { approved: true, wasActive: false };
    });

    if (!approved) {
      logger.warn("AltStream channel not approved", { login: identity.userLogin, userId: identity.userId });
      return res.status(403).json({
        success: false,
        code: "not_authorized",
        message: tr(req, "api.bot.ChannelNotOnAllow", {}, "Your channel is not on the allow-list. Contact me for access: https://parfaitfair.com/#contact"),
      });
    }

    // A new token replaces the old one. When the bot is already on, the proxy must learn it, or
    // chat would stop when the old token is removed. A failure here does not block sign-in.
    const previous = await getAltstreamCredential(db, identity.userId).catch(() => null);
    await storeAltstreamCredential(db, identity.userId, {
      botToken: identity.botToken,
      botName: identity.botName,
      tokenId: identity.tokenId,
      tokenPrefix: identity.tokenPrefix,
    });
    if (wasActive && previous?.tokenId !== identity.tokenId) {
      const proxy = await registerSubscription(identity.userLogin, identity.botToken);
      if (!proxy.ok) {
        logger.warn("Could not give the AltStream proxy the new bot token", { login: identity.userLogin, error: proxy.error });
      }
    }

    const sessionToken = issueSessionToken(identity);
    logger.info("AltStream sign-in", { login: identity.userLogin, userId: identity.userId, tokenId: identity.tokenId });

    return res.json({
      success: true,
      session_token: sessionToken,
      platform: identity.platform,
      user_login: identity.userLogin,
      user_id: identity.userId,
      display_name: identity.displayName,
    });
  } catch (error) {
    if (error instanceof AuthProviderError) {
      logger.warn("AltStream sign-in refused", { code: error.code });
      return res.status(error.statusCode).json({
        success: false,
        code: error.code,
        message: failureMessage(req, error.code),
      });
    }
    // Never log the error object: nothing in it is needed, and the request body holds the token.
    logger.error("AltStream sign-in failed", { error: (error as Error).message });
    return res.status(500).json({
      success: false,
      code: "sign_in_failed",
      message: tr(req, "api.auth.SignInFailed", {}, "Could not complete sign-in. Please try again."),
    });
  }
});

export default router;
