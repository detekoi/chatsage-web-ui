/**
 * Tests for altstream/client.ts: defensive parsing, error mapping, and no token in any error.
 */

import axios from "axios";
import {
  AltstreamApiError,
  getUser,
  listChannelRewards,
  lookupBotToken,
  resetAltstreamClientState,
} from "@/altstream/client";

jest.mock("axios");
jest.mock("@/config/logger", () => ({
  logger: { error: jest.fn(), warn: jest.fn(), info: jest.fn(), debug: jest.fn() },
}));

const mockGet = axios.get as jest.MockedFunction<typeof axios.get>;
const TOKEN = "as_bot_" + "8f4d".repeat(12);

function reply(status: number, data: unknown) {
  mockGet.mockResolvedValueOnce({ status, data } as never);
}

const entry = (over: Record<string, unknown> = {}) => ({
  id: "cbt_1",
  channel: "ParfaitFair",
  botName: "WildcatBot",
  tokenPrefix: "as_bot_8f4d8f4d...",
  createdById: "3afbc509-b57a-44d8-98b1-dfa0586bb9a9",
  createdAt: "2026-01-01T00:00:00Z",
  revokedAt: null,
  ...over,
});

beforeEach(() => {
  jest.clearAllMocks();
  resetAltstreamClientState();
});

describe("lookupBotToken", () => {
  it("returns the record and sends the token as a query parameter with a timeout", async () => {
    reply(200, { tokens: [entry()] });
    const record = await lookupBotToken(TOKEN);
    expect(record).toMatchObject({ id: "cbt_1", channel: "parfaitfair", botName: "WildcatBot", revokedAt: null });
    const [url, options] = mockGet.mock.calls[0] as [string, { params: Record<string, string>; timeout: number }];
    expect(url).toBe("https://altstream.online/api/v2/auth/bot-token");
    expect(options.params).toEqual({ token: TOKEN });
    expect(options.timeout).toBe(10_000);
  });

  it("picks the entry whose prefix starts the token", async () => {
    reply(200, { tokens: [entry({ id: "other", tokenPrefix: "as_bot_ffff..." }), entry({ id: "mine" })] });
    expect((await lookupBotToken(TOKEN))?.id).toBe("mine");
  });

  it("treats an empty list, a 404 or an unclear list as not found", async () => {
    reply(200, { tokens: [] });
    expect(await lookupBotToken(TOKEN)).toBeNull();
    reply(404, {});
    expect(await lookupBotToken(TOKEN)).toBeNull();
    reply(200, { tokens: [entry({ tokenPrefix: "as_bot_aaaa..." }), entry({ tokenPrefix: "as_bot_bbbb..." })] });
    expect(await lookupBotToken(TOKEN)).toBeNull();
  });

  it("reports an odd body as bad_response, a 5xx as unavailable and a 429 as rate_limited", async () => {
    reply(200, { tokens: [{ nothing: true }] });
    await expect(lookupBotToken(TOKEN)).rejects.toMatchObject({ kind: "bad_response" });
    reply(503, {});
    await expect(lookupBotToken(TOKEN)).rejects.toMatchObject({ kind: "unavailable" });
    reply(429, {});
    await expect(lookupBotToken(TOKEN)).rejects.toMatchObject({ kind: "rate_limited" });
  });

  it("never puts the token in the error from a network failure", async () => {
    mockGet.mockRejectedValueOnce(Object.assign(new Error(`connect failed ${TOKEN}`), { code: "ECONNABORTED" }));
    const error = await lookupBotToken(TOKEN).catch((e) => e);
    expect(error).toBeInstanceOf(AltstreamApiError);
    expect(error.kind).toBe("unavailable");
    expect(JSON.stringify([error.message, error.stack?.split("\n")[0]])).not.toContain(TOKEN);
  });

  it("limits one instance to a safe number of calls a minute", async () => {
    mockGet.mockResolvedValue({ status: 200, data: { tokens: [] } } as never);
    for (let i = 0; i < 45; i += 1) await lookupBotToken(TOKEN);
    await expect(lookupBotToken(TOKEN)).rejects.toMatchObject({ kind: "rate_limited" });
  });
});

describe("getUser", () => {
  it("sends the token as a bearer and reads the id, name and roles", async () => {
    reply(200, { id: "3afbc509", displayName: "ParfaitFair", channelName: "parfaitfair", roles: { broadcaster: true, isBot: false, junk: "x" } });
    const user = await getUser("parfaitfair", TOKEN);
    expect(user).toEqual({ id: "3afbc509", displayName: "ParfaitFair", channelName: "parfaitfair", roles: { broadcaster: true, isBot: false } });
    const [url, options] = mockGet.mock.calls[0] as [string, { headers: Record<string, string> }];
    expect(url).toBe("https://altstream.online/api/v2/users/parfaitfair");
    expect(options.headers.Authorization).toBe(`Bearer ${TOKEN}`);
  });

  it("refuses an answer with no id", async () => {
    reply(200, { displayName: "x" });
    await expect(getUser("x", TOKEN)).rejects.toMatchObject({ kind: "bad_response" });
  });

  it("maps 401 to unauthorized", async () => {
    reply(401, {});
    await expect(getUser("x", TOKEN)).rejects.toMatchObject({ kind: "unauthorized" });
  });
});

describe("listChannelRewards", () => {
  it("reads name or title and skips entries with no id or name", async () => {
    reply(200, {
      data: {
        channel: "parfaitfair",
        rewards: [
          { id: "r1", name: "Hydrate", cost: 100 },
          { id: 2, title: "Stretch" },
          { name: "No id" },
          { id: "r4" },
        ],
      },
    });
    expect(await listChannelRewards("parfaitfair")).toEqual([
      { id: "r1", name: "Hydrate", cost: 100 },
      { id: "2", name: "Stretch", cost: null },
    ]);
  });

  it("accepts a top-level list and an empty list, and rejects a body with neither", async () => {
    reply(200, { rewards: [{ id: "a", name: "A" }] });
    expect(await listChannelRewards("parfaitfair")).toHaveLength(1);
    reply(200, { data: { rewards: [] } });
    expect(await listChannelRewards("parfaitfair")).toEqual([]);
    reply(200, { data: {} });
    await expect(listChannelRewards("parfaitfair")).rejects.toMatchObject({ kind: "bad_response" });
  });
});
