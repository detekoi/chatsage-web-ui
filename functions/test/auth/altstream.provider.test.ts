/**
 * Tests for auth/altstream.provider.ts
 */

import { altstreamAuthProvider } from "@/auth/altstream.provider";
import { AuthProviderError } from "@/auth/provider";
import { AltstreamApiError, lookupBotToken, getUser } from "@/altstream/client";

jest.mock("@/config/logger", () => ({
  logger: { error: jest.fn(), warn: jest.fn(), info: jest.fn(), debug: jest.fn() },
}));

jest.mock("@/altstream/client", () => ({
  ...jest.requireActual("@/altstream/client"),
  lookupBotToken: jest.fn(),
  getUser: jest.fn(),
}));

const mockLookup = lookupBotToken as jest.MockedFunction<typeof lookupBotToken>;
const mockGetUser = getUser as jest.MockedFunction<typeof getUser>;

const TOKEN = "as_bot_" + "0123456789abcdef".repeat(3);
const OWNER_ID = "3afbc509-b57a-44d8-98b1-dfa0586bb9a9";

const record = (over = {}) => ({
  id: "cbt_1",
  channel: "parfaitfair",
  botName: "WildcatBot",
  tokenPrefix: "as_bot_01234567...",
  createdById: OWNER_ID,
  createdAt: null,
  revokedAt: null,
  ...over,
});
const owner = (over = {}) => ({
  id: OWNER_ID,
  displayName: "ParfaitFair",
  channelName: "parfaitfair",
  roles: { broadcaster: true },
  ...over,
});

const failureCode = async (token: unknown) => {
  const error = await altstreamAuthProvider.verify({ token } as never).catch((e) => e);
  expect(error).toBeInstanceOf(AuthProviderError);
  return (error as AuthProviderError).code;
};

beforeEach(() => {
  jest.clearAllMocks();
  mockLookup.mockResolvedValue(record());
  mockGetUser.mockResolvedValue(owner());
});

describe("altstreamAuthProvider", () => {
  it("declares the altstream platform", () => {
    expect(altstreamAuthProvider.platform).toBe("altstream");
  });

  it("verifies a good token into an as: identity with a lowercase login", async () => {
    mockLookup.mockResolvedValue(record({ channel: "parfaitfair" }));
    const identity = await altstreamAuthProvider.verify({ token: `  ${TOKEN}  ` });
    expect(identity).toMatchObject({
      platform: "altstream",
      userId: `as:${OWNER_ID}`,
      userLogin: "parfaitfair",
      displayName: "ParfaitFair",
      botToken: TOKEN,
      botName: "WildcatBot",
      tokenId: "cbt_1",
    });
    expect(mockGetUser).toHaveBeenCalledWith("parfaitfair", TOKEN);
  });

  it("accepts a token with no createdById (the early-preview answer may omit it)", async () => {
    mockLookup.mockResolvedValue(record({ createdById: null }));
    await expect(altstreamAuthProvider.verify({ token: TOKEN })).resolves.toMatchObject({ userId: `as:${OWNER_ID}` });
  });

  it.each([
    ["not a string", 42],
    ["empty", ""],
    ["wrong prefix", "abc_bot_" + "a".repeat(48)],
    ["too short", "as_bot_abc"],
    ["bad characters", "as_bot_" + "a".repeat(20) + " ; drop"],
  ])("rejects a malformed token (%s) before any network call", async (_name, token) => {
    expect(await failureCode(token)).toBe("malformed_token");
    expect(mockLookup).not.toHaveBeenCalled();
  });

  it("rejects a token AltStream does not know", async () => {
    mockLookup.mockResolvedValue(null);
    expect(await failureCode(TOKEN)).toBe("token_not_found");
  });

  it("rejects a revoked token", async () => {
    mockLookup.mockResolvedValue(record({ revokedAt: "2026-02-01T00:00:00Z" }));
    expect(await failureCode(TOKEN)).toBe("token_revoked");
    expect(mockGetUser).not.toHaveBeenCalled();
  });

  it("rejects a token made by someone other than the channel owner", async () => {
    mockLookup.mockResolvedValue(record({ createdById: "someone-else" }));
    expect(await failureCode(TOKEN)).toBe("token_not_owner");
  });

  it("rejects when the channel's user does not hold the broadcaster role", async () => {
    mockGetUser.mockResolvedValue(owner({ roles: { broadcaster: false } }));
    expect(await failureCode(TOKEN)).toBe("token_not_owner");
  });

  it("rejects a channel name that is not a valid AltStream login", async () => {
    mockLookup.mockResolvedValue(record({ channel: "bad name!" }));
    expect(await failureCode(TOKEN)).toBe("invalid_channel");
  });

  it("maps AltStream outages and limits to their own codes, never a success", async () => {
    mockLookup.mockRejectedValue(new AltstreamApiError("unavailable"));
    expect(await failureCode(TOKEN)).toBe("altstream_unavailable");
    mockLookup.mockRejectedValue(new AltstreamApiError("rate_limited"));
    expect(await failureCode(TOKEN)).toBe("altstream_rate_limited");
    mockLookup.mockResolvedValue(record());
    mockGetUser.mockRejectedValue(new AltstreamApiError("unauthorized"));
    expect(await failureCode(TOKEN)).toBe("token_not_found");
  });
});
