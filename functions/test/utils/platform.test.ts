/**
 * Tests for utils/platform.ts and the platform-aware parts of utils/channelKey.ts
 */

import {
  ALTSTREAM_PREFIX,
  PLATFORM_ALTSTREAM,
  PLATFORM_TWITCH,
  isAltstreamUserId,
  isChannelKey,
  isPlatform,
  isTwitchUserId,
  isUserIdFor,
  isValidLogin,
  platformCapabilities,
  platformDisplayName,
  platformOf,
  stripPlatform,
  withPlatform,
} from "@/utils/platform";
import { botChannelName, channelDocKey, channelPlatform, platformFieldsFor, sameChannel } from "@/utils/channelKey";
import { sanitizeLogin } from "@/utils/validation";
import { assertTwitchId, PlatformUnsupportedError } from "@/utils/errors";

describe("platformOf / stripPlatform / withPlatform", () => {
  it("treats bare values as Twitch", () => {
    expect(platformOf("123456")).toBe(PLATFORM_TWITCH);
    expect(platformOf("bob")).toBe(PLATFORM_TWITCH);
    expect(platformOf("")).toBe(PLATFORM_TWITCH);
    expect(platformOf(undefined)).toBe(PLATFORM_TWITCH);
  });

  it("treats the as: prefix as AltStream", () => {
    expect(ALTSTREAM_PREFIX).toBe("as:");
    expect(platformOf("as:3afbc509-b57a-44d8-98b1-dfa0586bb9a9")).toBe(PLATFORM_ALTSTREAM);
    expect(platformOf("as:bob")).toBe(PLATFORM_ALTSTREAM);
  });

  it("strips only the AltStream prefix", () => {
    expect(stripPlatform("as:usr_1")).toBe("usr_1");
    expect(stripPlatform("123")).toBe("123");
    expect(stripPlatform("as:as:x")).toBe("as:x");
  });

  it("builds platform-form values and is idempotent", () => {
    expect(withPlatform(PLATFORM_TWITCH, "bob")).toBe("bob");
    expect(withPlatform(PLATFORM_ALTSTREAM, "bob")).toBe("as:bob");
    expect(withPlatform(PLATFORM_ALTSTREAM, "as:bob")).toBe("as:bob");
    expect(withPlatform(PLATFORM_TWITCH, "as:bob")).toBe("bob");
  });
});

describe("validators", () => {
  it("accepts only digits as a Twitch ID", () => {
    expect(isTwitchUserId("123456")).toBe(true);
    expect(isTwitchUserId("as:123")).toBe(false);
    expect(isTwitchUserId("12a")).toBe(false);
    expect(isTwitchUserId("")).toBe(false);
    expect(isTwitchUserId(123)).toBe(false);
  });

  it("accepts as:<opaque id> as an AltStream ID", () => {
    expect(isAltstreamUserId("as:3afbc509-b57a-44d8-98b1-dfa0586bb9a9")).toBe(true);
    expect(isAltstreamUserId("as:a-b_C9")).toBe(true);
    expect(isAltstreamUserId("as:")).toBe(false);
    expect(isAltstreamUserId("as:has space")).toBe(false);
    expect(isAltstreamUserId("as:a/b")).toBe(false);
    expect(isAltstreamUserId("usr_1")).toBe(false);
  });

  it("accepts either platform's key and nothing else", () => {
    expect(isChannelKey("123")).toBe(true);
    expect(isChannelKey("as:usr_1")).toBe(true);
    expect(isChannelKey("bob")).toBe(false);
    expect(isChannelKey("as:")).toBe(false);
  });

  it("checks a user ID against a named platform", () => {
    expect(isUserIdFor(PLATFORM_TWITCH, "123")).toBe(true);
    expect(isUserIdFor(PLATFORM_TWITCH, "as:usr_1")).toBe(false);
    expect(isUserIdFor(PLATFORM_ALTSTREAM, "as:usr_1")).toBe(true);
    expect(isUserIdFor(PLATFORM_ALTSTREAM, "123")).toBe(false);
  });

  it("validates logins per platform", () => {
    expect(isValidLogin(PLATFORM_TWITCH, "Bob_99")).toBe(true);
    expect(isValidLogin(PLATFORM_TWITCH, "abc")).toBe(false); // Twitch minimum is 4
    expect(isValidLogin(PLATFORM_ALTSTREAM, "abc")).toBe(true);
    expect(isValidLogin(PLATFORM_ALTSTREAM, "a".repeat(41))).toBe(false);
    expect(isValidLogin(PLATFORM_ALTSTREAM, "as:bob")).toBe(false);
    expect(isValidLogin(PLATFORM_ALTSTREAM, "bob!")).toBe(false);
  });

  it("recognizes the two platforms", () => {
    expect(isPlatform("twitch")).toBe(true);
    expect(isPlatform("altstream")).toBe(true);
    expect(isPlatform("youtube")).toBe(false);
    expect(isPlatform(undefined)).toBe(false);
  });

  it("names the platforms for display", () => {
    expect(platformDisplayName(PLATFORM_TWITCH)).toBe("Twitch");
    expect(platformDisplayName(PLATFORM_ALTSTREAM)).toBe("AltStream");
  });
});

describe("platformCapabilities", () => {
  const keys = ["cheers", "follows", "vip", "announcements", "ads", "followage", "rewardCreate", "sharedChat"];

  it("has every capability on for Twitch", () => {
    const caps = platformCapabilities(PLATFORM_TWITCH);
    expect(Object.keys(caps).sort()).toEqual([...keys].sort());
    expect(Object.values(caps).every(Boolean)).toBe(true);
  });

  it("has every capability off for AltStream", () => {
    const caps = platformCapabilities(PLATFORM_ALTSTREAM);
    expect(Object.keys(caps).sort()).toEqual([...keys].sort());
    expect(Object.values(caps).some(Boolean)).toBe(false);
  });

  it("returns a copy, so a caller cannot change the table", () => {
    const caps = platformCapabilities(PLATFORM_TWITCH);
    caps.cheers = false;
    expect(platformCapabilities(PLATFORM_TWITCH).cheers).toBe(true);
  });
});

describe("sanitizeLogin", () => {
  it("keeps the Twitch rules", () => {
    expect(sanitizeLogin(PLATFORM_TWITCH, "  TestUser ")).toBe("testuser");
    expect(() => sanitizeLogin(PLATFORM_TWITCH, "abc")).toThrow();
  });

  it("uses the AltStream pattern for AltStream", () => {
    expect(sanitizeLogin(PLATFORM_ALTSTREAM, " Abc ")).toBe("abc");
    expect(() => sanitizeLogin(PLATFORM_ALTSTREAM, "as:abc")).toThrow();
    expect(() => sanitizeLogin(PLATFORM_ALTSTREAM, "")).toThrow();
  });
});

describe("channelDocKey", () => {
  it("returns the bare numeric key for Twitch, with or without a platform claim", () => {
    expect(channelDocKey({ userId: "123456", login: "bob" })).toBe("123456");
    expect(channelDocKey({ userId: " 123456 ", login: "bob", platform: PLATFORM_TWITCH })).toBe("123456");
  });

  it("returns the as: key for AltStream", () => {
    expect(channelDocKey({ userId: "as:3afbc509-b57a-44d8-98b1-dfa0586bb9a9", login: "bob" })).toBe("as:3afbc509-b57a-44d8-98b1-dfa0586bb9a9");
    expect(channelDocKey({ userId: "as:3afbc509-b57a-44d8-98b1-dfa0586bb9a9", login: "bob", platform: PLATFORM_ALTSTREAM })).toBe("as:3afbc509-b57a-44d8-98b1-dfa0586bb9a9");
  });

  it("throws on a login, an empty ID, or a platform that disagrees with the ID", () => {
    expect(() => channelDocKey({ userId: "bob", login: "bob" })).toThrow(/No broadcaster ID/);
    expect(() => channelDocKey({ userId: "", login: "bob" })).toThrow();
    expect(() => channelDocKey({ userId: "as:", login: "bob" })).toThrow();
    expect(() => channelDocKey({ userId: "as:usr_1", login: "bob", platform: PLATFORM_TWITCH })).toThrow(/does not match/);
    expect(() => channelDocKey({ userId: "123", login: "bob", platform: PLATFORM_ALTSTREAM })).toThrow(/does not match/);
  });
});

describe("channel names and platform fields", () => {
  it("names a channel for the bot: bare login on Twitch, as:<login> on AltStream", () => {
    expect(botChannelName({ userId: "123", login: "Bob" })).toBe("bob");
    expect(botChannelName({ userId: "as:usr_1", login: "bob", platform: PLATFORM_ALTSTREAM })).toBe("as:bob");
    expect(botChannelName({ userId: "as:usr_1", login: "bob" })).toBe("as:bob");
  });

  it("derives the platform from the claim, else from the ID", () => {
    expect(channelPlatform({ userId: "123" })).toBe(PLATFORM_TWITCH);
    expect(channelPlatform({ userId: "as:usr_1" })).toBe(PLATFORM_ALTSTREAM);
    expect(channelPlatform({ userId: "123", platform: PLATFORM_TWITCH })).toBe(PLATFORM_TWITCH);
  });

  it("leaves Twitch documents as they were and names the platform for AltStream", () => {
    expect(platformFieldsFor({ userId: "123" })).toEqual({ twitchUserId: "123" });
    expect(platformFieldsFor({ userId: "as:usr_1" })).toEqual({ platform: "altstream", platformUserId: "usr_1" });
  });
});

describe("sameChannel", () => {
  it("is true only for the same platform and the same ID", () => {
    expect(sameChannel({ userId: "123" }, { userId: "123" })).toBe(true);
    expect(sameChannel({ userId: "as:usr_1" }, { userId: "as:usr_1" })).toBe(true);
    expect(sameChannel({ userId: "123" }, { userId: "124" })).toBe(false);
    expect(sameChannel({ userId: "as:usr_1" }, { userId: "as:usr_2" })).toBe(false);
  });

  it("never matches across platforms, even for the same opaque ID", () => {
    expect(sameChannel({ userId: "123" }, { userId: "as:123" })).toBe(false);
    expect(sameChannel({ userId: "as:123" }, { userId: "123" })).toBe(false);
  });

  it("is false for anything that is not a channel key", () => {
    expect(sameChannel({ userId: "bob" }, { userId: "bob" })).toBe(false);
    expect(sameChannel({ userId: "" }, { userId: "" })).toBe(false);
  });
});

describe("assertTwitchId", () => {
  it("passes a Twitch ID and refuses an AltStream ID", () => {
    expect(() => assertTwitchId("123")).not.toThrow();
    expect(() => assertTwitchId("as:usr_1")).toThrow(PlatformUnsupportedError);
  });
});
