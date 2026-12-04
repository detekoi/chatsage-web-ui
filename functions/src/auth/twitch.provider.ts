/**
 * Twitch auth provider: the existing OAuth authorization-code flow, moved
 * behind the AuthProvider interface with the same requests in the same order.
 */

import axios from "axios";
import {
  TWITCH_CLIENT_ID,
  TWITCH_CLIENT_SECRET,
  CALLBACK_REDIRECT_URI_CONFIG,
  TWITCH_TOKEN_URL,
  TWITCH_VALIDATE_URL,
} from "@/config/constants";
import { logger } from "@/config/logger";
import { PLATFORM_TWITCH } from "@/utils/platform";
import { AuthProvider, VerifiedIdentity } from "./provider";

export interface TwitchCredential {
  /** The authorization code from the OAuth callback. */
  code: string;
}

export interface TwitchVerifiedIdentity extends VerifiedIdentity {
  /** Kept by the caller in Firestore so the bot can act for the broadcaster later. */
  refreshToken: string;
}

export const twitchAuthProvider: AuthProvider<TwitchCredential, TwitchVerifiedIdentity> = {
  platform: PLATFORM_TWITCH,

  async verify({ code }: TwitchCredential): Promise<TwitchVerifiedIdentity> {
    // Exchange authorization code for tokens
    logger.info("Exchanging authorization code for tokens");

    const tokenResponse = await axios.post(TWITCH_TOKEN_URL, null, {
      params: {
        client_id: TWITCH_CLIENT_ID,
        client_secret: TWITCH_CLIENT_SECRET,
        code,
        grant_type: "authorization_code",
        redirect_uri: CALLBACK_REDIRECT_URI_CONFIG,
      },
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      timeout: 15000,
    });

    logger.info("Token exchange successful");

    const accessToken = tokenResponse.data.access_token;
    const refreshToken = tokenResponse.data.refresh_token;

    if (!accessToken || !refreshToken) {
      throw new Error("Missing access or refresh token from Twitch");
    }

    // Validate the access token
    await axios.get(TWITCH_VALIDATE_URL, {
      headers: { Authorization: `Bearer ${accessToken}` },
      timeout: 15000,
    });

    logger.info("Token validated successfully");

    // Fetch user information
    const userResponse = await axios.get("https://api.twitch.tv/helix/users", {
      headers: {
        Authorization: `Bearer ${accessToken}`,
        "Client-ID": TWITCH_CLIENT_ID,
      },
      timeout: 15000,
    });

    const twitchUserData = userResponse.data?.data?.[0];

    if (!twitchUserData) {
      throw new Error("Failed to get user info from Twitch");
    }

    return {
      platform: PLATFORM_TWITCH,
      userId: twitchUserData.id,
      userLogin: twitchUserData.login,
      displayName: twitchUserData.display_name,
      email: twitchUserData.email,
      refreshToken,
    };
  },
};
