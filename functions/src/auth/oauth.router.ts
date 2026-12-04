/**
 * OAuth router
 * Handles Twitch OAuth authentication flow
 */

import { Router, Request, Response } from "express";
import { getDb, FieldValue } from "@/config/database";
import {
  TWITCH_CLIENT_ID,
  CALLBACK_REDIRECT_URI_CONFIG,
  FRONTEND_URL_CONFIG,
} from "@/config/constants";
import { logger } from "@/config/logger";
import { TWITCH_OAUTH_SCOPES } from "@/config/constants";
import { tr } from "@/i18n";
import { redirectToFrontendWithError } from "@/utils/errors";
import { twitchAuthProvider } from "./twitch.provider";
import { managedChannelRef, issueSessionToken } from "./provider";
import { readImportTicket } from "./importTicket";
import { importTwitchChannel } from "@/altstream/importTwitch";
import { platformFieldsFor } from "@/utils/channelKey";
import { storeTwitchRefreshToken } from "@/tokens/firestoreRefreshToken.service";
import { issueState, consumeState } from "./state";
import { createExchangeCode, redeemExchangeCode } from "./exchange";

const router = Router();

/** Sends the browser back to the dashboard with the result of an import in the query. */
function redirectToDashboardWithImport(res: Response, params: Record<string, string>) {
  const url = new URL("/dashboard.html", FRONTEND_URL_CONFIG);
  for (const [key, value] of Object.entries(params)) url.searchParams.set(key, value);
  return res.redirect(url.toString());
}

/**
 * The import branch of the callback. It checks who signed in with Twitch and copies the setup of
 * that Twitch channel to the AltStream channel from the ticket. It makes no session, stores no
 * Twitch token and changes nothing on Twitch.
 */
async function runTwitchImport(res: Response, code: string, altstreamUserId: string) {
  try {
    const identity = await twitchAuthProvider.verify({ code });
    const result = await importTwitchChannel(getDb(), {
      twitchUserId: identity.userId,
      altstreamUserId,
    });

    if (!result.ok) {
      logger.warn("Twitch import refused", { reason: result.reason, altstreamUserId });
      return redirectToDashboardWithImport(res, { import: "failed", reason: result.reason as string });
    }
    return redirectToDashboardWithImport(res, {
      import: "ok",
      copied: String(result.copied),
      skipped: String(result.skipped),
    });
  } catch (error) {
    logger.error("Twitch import failed", { altstreamUserId, error: (error as Error).message });
    return redirectToDashboardWithImport(res, { import: "failed", reason: "error" });
  }
}

/**
 * Builds the Twitch OAuth authorization URL
 */
function buildTwitchAuthUrl(
  clientId: string,
  redirectUri: string,
  state: string,
  scopes: readonly string[] = TWITCH_OAUTH_SCOPES,
): URL {
  const authUrl = new URL("https://id.twitch.tv/oauth2/authorize");
  authUrl.searchParams.set("client_id", clientId);
  authUrl.searchParams.set("redirect_uri", redirectUri);
  authUrl.searchParams.set("response_type", "code");
  authUrl.searchParams.set("scope", scopes.join(" "));
  authUrl.searchParams.set("state", state);
  authUrl.searchParams.set("force_verify", "true");
  return authUrl;
}

/**
 * GET /auth/twitch
 * Initiates the Twitch OAuth flow
 */
router.get("/twitch", (req: Request, res: Response) => {
  // Import: a signed-in AltStream channel proves it also owns a Twitch channel, to copy its setup.
  // The ticket (see ./importTicket) names the AltStream user. The state cookie carries that under
  // a MAC (see ./state), so the callback takes it from neither the query nor a hand-made cookie. No Twitch scope is asked for: the import only
  // needs to know who signed in.
  if (req.query.intent === "import") {
    const altstreamUserId = readImportTicket(req.query.ticket);
    if (!altstreamUserId) {
      logger.warn("Twitch import started with a bad or expired ticket");
      return redirectToDashboardWithImport(res, { import: "failed", reason: "expired" });
    }
    logger.info("Initiating Twitch OAuth flow for an import", { altstreamUserId });
    const importState = issueState(res, { r: "/", i: "import", u: altstreamUserId });
    return res.redirect(
      buildTwitchAuthUrl(TWITCH_CLIENT_ID, CALLBACK_REDIRECT_URI_CONFIG, importState, []).toString(),
    );
  }

  logger.info("Initiating Twitch OAuth flow");

  const frontendRedirect = (req.query.redirect as string) || "/";

  // `state` is now just the nonce. frontendRedirect moves into the cookie so
  // the callback reads a server-set value rather than one that round-tripped
  // through Twitch and the browser.
  const state = issueState(res, { r: frontendRedirect });

  logger.debug("Generated OAuth state", {
    frontendRedirect,
    callbackUri: CALLBACK_REDIRECT_URI_CONFIG,
  });

  const authUrl = buildTwitchAuthUrl(
    TWITCH_CLIENT_ID,
    CALLBACK_REDIRECT_URI_CONFIG,
    state,
  );

  logger.info("Redirecting to Twitch authorization", {
    authUrl: authUrl.toString(),
  });

  res.redirect(authUrl.toString());
});

/**
 * GET /auth/twitch/callback
 * Handles the OAuth callback from Twitch
 */
router.get("/twitch/callback", async (req: Request, res: Response) => {
  logger.info("OAuth callback received");

  const {
    code,
    state: twitchQueryState,
    error: twitchError,
    error_description: twitchErrorDescription,
  } = req.query;

  // Bind this callback to the browser that started the flow, before the
  // authorization code is exchanged and before any token is minted. The cookie
  // is consumed and cleared here on every path, so a state cannot be replayed.
  const stateResult = consumeState(req, res);
  // This repo compiles with `strict: false`, so narrowing the result union via
  // `!stateResult.ok` does not work. Destructure both arms up front instead.
  const frontendRedirect = stateResult.ok ? stateResult.payload.r : null;
  const stateFailure = stateResult.ok ? null : stateResult.reason;
  const importUserId = stateResult.ok && stateResult.payload.i === "import" ? stateResult.payload.u : null;

  // Handle explicit Twitch errors
  if (twitchError && importUserId) {
    logger.warn("Twitch import was not authorized", { error: twitchError });
    return redirectToDashboardWithImport(res, { import: "failed", reason: "denied" });
  }
  if (twitchError) {
    logger.error("Twitch OAuth error", {
      error: twitchError,
      description: twitchErrorDescription,
    });
    return redirectToFrontendWithError(
      res,
      twitchError as string,
      twitchErrorDescription as string,
      twitchQueryState as string,
      frontendRedirect,
    );
  }

  if (stateFailure) {
    logger.error("State validation failed", { reason: stateFailure });
    return redirectToFrontendWithError(
      res,
      "invalid_state",
      "Could not verify that this login started in your browser. Please try signing in again.",
      twitchQueryState as string,
    );
  }

  logger.debug("State validated successfully");

  if (importUserId) {
    return runTwitchImport(res, code as string, importUserId);
  }

  try {
    const db = getDb();

    // Exchange the code, validate the token, and read the user (see ./twitch.provider)
    const identity = await twitchAuthProvider.verify({ code: code as string });
    const refreshToken = identity.refreshToken;

    const twitchUser = {
      id: identity.userId,
      login: identity.userLogin,
      displayName: identity.displayName,
      email: identity.email,
    };

    logger.info("Twitch user fetched successfully", {
      login: twitchUser.login,
      userId: twitchUser.id,
    });

    // Store refresh token in Firestore (users/{twitchUserId}/private/oauth)
    await storeTwitchRefreshToken(db, twitchUser.id, refreshToken, {
      reason: "oauth-callback",
    });

    // Allow-list gate: only pre-approved channels (admin-created docs) can log in.
    // If no managedChannels document exists, the channel is not approved.
    const userDocRef = managedChannelRef(db, identity);
    const existingDoc = await userDocRef.get();
    if (!existingDoc.exists) {
      logger.warn("Channel not approved — no managedChannels document", {
        login: twitchUser.login,
        userId: twitchUser.id,
      });
      return redirectToFrontendWithError(
        res,
        "not_authorized",
        "Your channel is not on the allow-list.",
        twitchQueryState as string,
        frontendRedirect,
      );
    }

    // Update (never create) the approved channel's metadata
    await userDocRef.set(
      {
        ...platformFieldsFor(identity),
        displayName: twitchUser.displayName,
        email: twitchUser.email || null,
        lastLoginAt: FieldValue.serverTimestamp(),
        needsTwitchReAuth: false,
        lastTokenError: null,
        lastTokenErrorAt: null,
      },
      { merge: true },
    );

    logger.info("User data stored in Firestore", {
      login: twitchUser.login,
    });

    // Create JWT session token
    const sessionToken = issueSessionToken(identity);

    logger.info("JWT session token created", { login: twitchUser.login });

    // The redirect carries a single-use code, not the token. The token itself
    // would otherwise sit in browser history, in the Referer of anything the
    // landing page loads, and in reach of that page's analytics.
    const exchangeCode = await createExchangeCode(db, sessionToken);

    const frontendAuthCompleteUrl = new URL(FRONTEND_URL_CONFIG);
    frontendAuthCompleteUrl.pathname = "/auth-complete.html";
    frontendAuthCompleteUrl.searchParams.append("user_login", twitchUser.login);
    frontendAuthCompleteUrl.searchParams.append("user_id", twitchUser.id);
    frontendAuthCompleteUrl.searchParams.append("state", twitchQueryState as string);
    frontendAuthCompleteUrl.searchParams.append("code", exchangeCode);

    logger.info("Redirecting to frontend auth-complete", {
      login: twitchUser.login,
      redirectUrl: frontendAuthCompleteUrl.pathname,
    });

    return res.redirect(frontendAuthCompleteUrl.toString());
  } catch (error: unknown) {
    const err = error as { response?: { data?: unknown }; message: string; stack?: string };
    logger.error("OAuth callback error", {
      error: err.response ? JSON.stringify(err.response.data) : err.message,
      stack: err.stack,
    });

    return redirectToFrontendWithError(
      res,
      "auth_failed",
      "Authentication failed with Twitch due to an internal server error",
      twitchQueryState as string,
      frontendRedirect,
    );
  }
});

/**
 * POST /auth/exchange
 * Trades the single-use code from the callback redirect for the session token.
 *
 * Unauthenticated by necessity — this is how a session is obtained in the first
 * place. Its only credential is the code, which is high-entropy, one-minute,
 * single-use, and stored only as a hash.
 */
router.post("/exchange", async (req: Request, res: Response) => {
  const { code } = req.body ?? {};

  // Shape-check before hashing and hitting Firestore: createExchangeCode only
  // ever mints 32 hex-encoded bytes, so anything else cannot match a row.
  if (typeof code !== "string" || !/^[0-9a-f]{64}$/.test(code)) {
    return res.status(400).json({
      success: false,
      message: tr(req, "api.auth.MalformedExchangeCode", {}, "Missing or malformed exchange code"),
    });
  }

  try {
    const result = await redeemExchangeCode(getDb(), code);

    if (!result.ok) {
      logger.warn("Exchange code refused", { reason: result.reason });
      return res.status(400).json({
        success: false,
        message: tr(req, "api.auth.SignInLinkExpired", {}, "This sign-in link has already been used or has expired. Please sign in again."),
      });
    }

    logger.info("Exchange code redeemed");
    return res.json({ success: true, session_token: result.sessionToken });
  } catch (error) {
    logger.error("Exchange code redemption failed", {
      error: (error as Error).message,
    });
    return res.status(500).json({
      success: false,
      message: tr(req, "api.auth.SignInFailed", {}, "Could not complete sign-in. Please try again."),
    });
  }
});

export default router;
