/**
 * The registered auth providers, one per platform.
 */

import { Platform, PLATFORM_ALTSTREAM, PLATFORM_TWITCH } from "@/utils/platform";
import { AuthProvider } from "./provider";
import { twitchAuthProvider } from "./twitch.provider";
import { altstreamAuthProvider } from "./altstream.provider";

const providers: Partial<Record<Platform, AuthProvider>> = {
  [PLATFORM_TWITCH]: twitchAuthProvider,
  [PLATFORM_ALTSTREAM]: altstreamAuthProvider,
};

/** The provider for a platform, or undefined when none is registered yet. */
export function getAuthProvider(platform: Platform): AuthProvider | undefined {
  return providers[platform];
}
