/**
 * AltStream sessions on the dashboard API: status re-check, bot add/remove with the proxy,
 * the check-in reward picker, and the Twitch import start.
 */

import express from "express";
import rateLimit from "express-rate-limit";
import request from "supertest";
import { FakeFirestore } from "../helpers/fakeFirestore";

jest.mock("@/config/logger", () => ({
  logger: {
    error: jest.fn(), warn: jest.fn(), info: jest.fn(), debug: jest.fn(),
    child: jest.fn().mockReturnValue({ error: jest.fn(), warn: jest.fn(), info: jest.fn(), debug: jest.fn() }),
  },
}));

const fake = new FakeFirestore();
jest.mock("@/config/database", () => ({
  getDb: () => fake,
  FieldValue: { serverTimestamp: () => "SERVER_TIMESTAMP" },
}));

jest.mock("@/tokens", () => ({
  getValidTwitchTokenForUser: jest.fn().mockResolvedValue("tok"),
  clearUserTokens: jest.fn().mockResolvedValue(true),
}));
jest.mock("@/twitch", () => ({
  ensureStreamEventSubscriptions: jest.fn(),
  deleteAllSubscriptionsForUser: jest.fn(),
  addModerator: jest.fn(),
  getUserIdFromUsername: jest.fn(),
  getChannelStreamLanguage: jest.fn(),
  ensureAdBreakSubscription: jest.fn().mockResolvedValue(undefined),
}));
jest.mock("@/utils/promptSafety", () => ({
  screenPromptField: jest.fn().mockResolvedValue(null),
}));

jest.mock("@/altstream/client", () => ({
  ...jest.requireActual("@/altstream/client"),
  lookupBotToken: jest.fn(),
  listChannelRewards: jest.fn(),
}));
jest.mock("@/altstream/proxy", () => ({
  registerSubscription: jest.fn(),
  removeSubscription: jest.fn(),
}));

import { authenticateApiRequest, createSessionToken } from "@/auth/jwt.middleware";
import botRouter from "@/api/bot.router";
import authStatusRouter from "@/api/authStatus.router";
import checkinRouter from "@/api/checkin.router";
import importRouter from "@/api/import.router";
import autoChatRouter from "@/api/autoChat.router";
import { ensureAdBreakSubscription } from "@/twitch";
import { AltstreamApiError, lookupBotToken, listChannelRewards } from "@/altstream/client";
import { registerSubscription, removeSubscription } from "@/altstream/proxy";
import { clearAltstreamSessionCache } from "@/altstream/session";
import { getValidTwitchTokenForUser } from "@/tokens";
import { readImportTicket } from "@/auth/importTicket";

const mockLookup = lookupBotToken as jest.MockedFunction<typeof lookupBotToken>;
const mockRewards = listChannelRewards as jest.MockedFunction<typeof listChannelRewards>;
const mockRegister = registerSubscription as jest.MockedFunction<typeof registerSubscription>;
const mockRemove = removeSubscription as jest.MockedFunction<typeof removeSubscription>;

const OWNER_ID = "3afbc509-b57a-44d8-98b1-dfa0586bb9a9";
const KEY = `as:${OWNER_ID}`;
const TOKEN = "as_bot_" + "0123456789abcdef".repeat(3);

const altToken = createSessionToken({ login: "parfaitfair", userId: KEY, platform: "altstream", displayName: "ParfaitFair" });
const twitchToken = createSessionToken({ login: "parfaitfair", userId: "123456", displayName: "ParfaitFair" });
const auth = (token: string) => ({ Authorization: `Bearer ${token}` });

function app() {
  const a = express();
  a.use(express.json());
  a.use(rateLimit({ windowMs: 60000, max: 1000 }));
  a.use(authenticateApiRequest);
  a.use("/bot", botRouter);
  a.use("/auth", authStatusRouter);
  a.use("/checkin", checkinRouter);
  a.use("/import", importRouter);
  a.use("/auto-chat", autoChatRouter);
  return a;
}

const goodRecord = {
  id: "cbt_1", channel: "parfaitfair", botName: "WildcatBot", tokenPrefix: "as_bot_01234567...",
  createdById: OWNER_ID, createdAt: null, revokedAt: null,
};

beforeEach(() => {
  jest.clearAllMocks();
  fake.store.clear();
  clearAltstreamSessionCache();
  fake.seed(`managedChannels/${KEY}`, { platform: "altstream", channelName: "parfaitfair", isActive: false });
  fake.seed(`users/${KEY}/private/altstream`, { botToken: TOKEN, tokenId: "cbt_1", botName: "WildcatBot" });
  mockLookup.mockResolvedValue(goodRecord);
  mockRegister.mockResolvedValue({ ok: true });
  mockRemove.mockResolvedValue({ ok: true });
});

describe("GET /auth/status for an AltStream session", () => {
  it("re-checks the stored token and answers with the platform and capabilities", async () => {
    const res = await request(app()).get("/auth/status").set(auth(altToken));
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ success: true, isAuthenticated: true, tokenChecked: true, platform: "altstream" });
    expect(res.body.capabilities.ads).toBe(false);
    expect(mockLookup).toHaveBeenCalledWith(TOKEN);
  });

  it("caches a good answer for five minutes", async () => {
    await request(app()).get("/auth/status").set(auth(altToken));
    await request(app()).get("/auth/status").set(auth(altToken));
    expect(mockLookup).toHaveBeenCalledTimes(1);
  });

  it("ends the session with 401 and altstream_token_revoked when the token was removed", async () => {
    mockLookup.mockResolvedValue({ ...goodRecord, revokedAt: "2026-02-01T00:00:00Z" });
    const res = await request(app()).get("/auth/status").set(auth(altToken));
    expect(res.status).toBe(401);
    expect(res.body).toMatchObject({ success: false, code: "altstream_token_revoked", needsReAuth: true, platform: "altstream" });
  });

  it("treats a token AltStream no longer knows as removed", async () => {
    mockLookup.mockResolvedValue(null);
    const res = await request(app()).get("/auth/status").set(auth(altToken));
    expect(res.status).toBe(401);
    expect(res.body.code).toBe("altstream_token_revoked");
  });

  it("answers altstream_token_missing when no token is stored", async () => {
    fake.store.delete(`users/${KEY}/private/altstream`);
    const res = await request(app()).get("/auth/status").set(auth(altToken));
    expect(res.status).toBe(401);
    expect(res.body.code).toBe("altstream_token_missing");
  });

  it("keeps the session when AltStream cannot be reached, and does not cache that", async () => {
    mockLookup.mockRejectedValue(new AltstreamApiError("unavailable"));
    const res = await request(app()).get("/auth/status").set(auth(altToken));
    expect(res.status).toBe(200);
    expect(res.body.tokenChecked).toBe(false);
    mockLookup.mockResolvedValue(goodRecord);
    await request(app()).get("/auth/status").set(auth(altToken));
    expect(mockLookup).toHaveBeenCalledTimes(2);
  });

  it("does not re-check anything for a Twitch session", async () => {
    const res = await request(app()).get("/auth/status").set(auth(twitchToken));
    expect(res.status).toBe(200);
    expect(res.body.platform).toBe("twitch");
    expect(mockLookup).not.toHaveBeenCalled();
  });
});

describe("POST /bot/add and /bot/remove for an AltStream session", () => {
  it("add: registers the proxy subscription, then sets isActive", async () => {
    const res = await request(app()).post("/bot/add").set(auth(altToken));
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ success: true, isActive: true });
    expect(mockRegister).toHaveBeenCalledWith("parfaitfair", TOKEN);
    expect(fake.read(`managedChannels/${KEY}`)).toMatchObject({ isActive: true, platform: "altstream", channelName: "parfaitfair" });
    expect(getValidTwitchTokenForUser).not.toHaveBeenCalled();
  });

  it("add: a failed proxy call leaves the channel off and answers 502 altstream_proxy_failed", async () => {
    mockRegister.mockResolvedValue({ ok: false, error: "unreachable" });
    const res = await request(app()).post("/bot/add").set(auth(altToken));
    expect(res.status).toBe(502);
    expect(res.body).toMatchObject({ success: false, code: "altstream_proxy_failed", isActive: false });
    expect(fake.read(`managedChannels/${KEY}`)?.isActive).toBe(false);
  });

  it("add: a missing token answers 409 and does not call the proxy", async () => {
    fake.store.delete(`users/${KEY}/private/altstream`);
    const res = await request(app()).post("/bot/add").set(auth(altToken));
    expect(res.status).toBe(409);
    expect(res.body.code).toBe("altstream_token_missing");
    expect(mockRegister).not.toHaveBeenCalled();
  });

  it("add: an unapproved channel (no managed doc) is refused", async () => {
    fake.store.delete(`managedChannels/${KEY}`);
    const res = await request(app()).post("/bot/add").set(auth(altToken));
    expect(res.status).toBe(403);
    expect(res.body.code).toBe("not_authorized");
  });

  it("remove: deactivates, then removes the proxy subscription", async () => {
    fake.seed(`managedChannels/${KEY}`, { platform: "altstream", isActive: true });
    const res = await request(app()).post("/bot/remove").set(auth(altToken));
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ success: true, isActive: false, proxyTeardown: "removed" });
    expect(mockRemove).toHaveBeenCalledWith("parfaitfair");
    expect(fake.read(`managedChannels/${KEY}`)).toMatchObject({ isActive: false, proxyTeardownPending: false });
  });

  it("remove: a failed proxy call still turns the bot off and flags the teardown", async () => {
    fake.seed(`managedChannels/${KEY}`, { platform: "altstream", isActive: true });
    mockRemove.mockResolvedValue({ ok: false, error: "status_500" });
    const res = await request(app()).post("/bot/remove").set(auth(altToken));
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ success: true, isActive: false, proxyTeardown: "failed" });
    expect(fake.read(`managedChannels/${KEY}`)).toMatchObject({ isActive: false, proxyTeardownPending: true });
  });

  it("status: reads the as: document and skips Twitch", async () => {
    fake.seed(`managedChannels/${KEY}`, { isActive: true, channelName: "parfaitfair" });
    const res = await request(app()).get("/bot/status").set(auth(altToken));
    expect(res.body).toMatchObject({ success: true, isActive: true, channelName: "parfaitfair" });
    expect(getValidTwitchTokenForUser).not.toHaveBeenCalled();
  });
});

describe("check-in for an AltStream session", () => {
  it("GET /checkin/rewards lists the channel's rewards from AltStream", async () => {
    mockRewards.mockResolvedValue([{ id: "r1", name: "Hydrate", cost: 100 }]);
    const res = await request(app()).get("/checkin/rewards").set(auth(altToken));
    expect(res.status).toBe(200);
    expect(res.body.rewards).toEqual([{ id: "r1", name: "Hydrate", cost: 100 }]);
    expect(mockRewards).toHaveBeenCalledWith("parfaitfair");
  });

  it("GET /checkin/rewards answers 502 when AltStream is down", async () => {
    mockRewards.mockRejectedValue(new AltstreamApiError("unavailable"));
    const res = await request(app()).get("/checkin/rewards").set(auth(altToken));
    expect(res.status).toBe(502);
    expect(res.body.code).toBe("altstream_unavailable");
  });

  it("GET /checkin/rewards is refused for a Twitch session", async () => {
    const res = await request(app()).get("/checkin/rewards").set(auth(twitchToken));
    expect(res.status).toBe(403);
    expect(res.body.code).toBe("platform_unsupported");
  });

  it("PUT saves the template and the chosen reward under the as: key, and creates nothing on Twitch", async () => {
    mockRewards.mockResolvedValue([{ id: "r1", name: "Hydrate", cost: 100 }]);
    const res = await request(app()).put("/checkin").set(auth(altToken)).send({
      enabled: true, responseTemplate: "$(user) is in!", useAi: false, aiPrompt: "", altstreamRewardId: "r1", title: "ignored", cost: 5,
    });
    expect(res.status).toBe(200);
    expect(fake.read(`customCommands/${KEY}/checkinConfig/settings`)).toMatchObject({
      enabled: true, altstreamRewardId: "r1", altstreamRewardName: "Hydrate", responseTemplate: "$(user) is in!", useAi: false,
    });
    expect(fake.read(`customCommands/${KEY}/checkinConfig/settings`)).not.toHaveProperty("rewardId");
    expect(fake.read(`customCommands/${KEY}/checkinConfig/settings`)).not.toHaveProperty("cost");
    expect(getValidTwitchTokenForUser).not.toHaveBeenCalled();
  });

  it("PUT refuses enabling with no reward, an odd id, or a reward the channel does not have", async () => {
    mockRewards.mockResolvedValue([{ id: "r1", name: "Hydrate", cost: 100 }]);
    let res = await request(app()).put("/checkin").set(auth(altToken)).send({ enabled: true });
    expect(res.status).toBe(400);
    expect(res.body.code).toBe("reward_required");
    res = await request(app()).put("/checkin").set(auth(altToken)).send({ enabled: true, altstreamRewardId: "../x" });
    expect(res.body.code).toBe("invalid_reward");
    res = await request(app()).put("/checkin").set(auth(altToken)).send({ enabled: true, altstreamRewardId: "zzz" });
    expect(res.body.code).toBe("reward_not_found");
    expect(fake.read(`customCommands/${KEY}/checkinConfig/settings`)).toBeUndefined();
  });

  it("PUT can save with the feature off and no reward", async () => {
    const res = await request(app()).put("/checkin").set(auth(altToken)).send({ enabled: false, responseTemplate: "hi" });
    expect(res.status).toBe(200);
    expect(mockRewards).not.toHaveBeenCalled();
  });

  it("DELETE disables locally and does not call Twitch", async () => {
    fake.seed(`customCommands/${KEY}/checkinConfig/settings`, { enabled: true, altstreamRewardId: "r1" });
    const res = await request(app()).delete("/checkin").set(auth(altToken));
    expect(res.status).toBe(200);
    expect(fake.read(`customCommands/${KEY}/checkinConfig/settings`)).toMatchObject({ enabled: false, altstreamRewardId: "r1" });
    expect(getValidTwitchTokenForUser).not.toHaveBeenCalled();
  });
});

describe("auto-chat for an AltStream session", () => {
  it("refuses ads: true, writes nothing, and does not call Twitch", async () => {
    const res = await request(app()).post("/auto-chat").set(auth(altToken)).send({ mode: "low", categories: { ads: true } });
    expect(res.status).toBe(403);
    expect(res.body.code).toBe("platform_unsupported");
    expect(fake.read(`autoChatConfigs/${KEY}`)).toBeUndefined();
    expect(ensureAdBreakSubscription).not.toHaveBeenCalled();
  });

  it("saves with ads: false, as the dashboard sends it, and does not call Twitch", async () => {
    const res = await request(app()).post("/auto-chat").set(auth(altToken)).send({ mode: "low", categories: { greetings: true, ads: false } });
    expect(res.status).toBe(200);
    expect(fake.read(`autoChatConfigs/${KEY}`)).toMatchObject({ mode: "low", categories: { greetings: true, ads: false } });
    expect(ensureAdBreakSubscription).not.toHaveBeenCalled();
  });

  it("still lets a Twitch session change ads", async () => {
    fake.seed("managedChannels/123456", { channelName: "parfaitfair", isActive: true });
    const res = await request(app()).post("/auto-chat").set(auth(twitchToken)).send({ categories: { ads: true } });
    expect(res.status).toBe(200);
    expect(ensureAdBreakSubscription).toHaveBeenCalledWith("123456", true);
  });
});

describe("Twitch import start", () => {
  it("POST /import/twitch/start returns the sign-in address with a ticket that names this channel", async () => {
    const res = await request(app()).post("/import/twitch/start").set(auth(altToken));
    expect(res.status).toBe(200);
    const url = new URL(res.body.url);
    expect(url.pathname).toBe("/auth/twitch");
    expect(url.searchParams.get("intent")).toBe("import");
    expect(readImportTicket(url.searchParams.get("ticket"))).toBe(KEY);
  });

  it("refuses a Twitch session and a channel that already imported", async () => {
    let res = await request(app()).post("/import/twitch/start").set(auth(twitchToken));
    expect(res.status).toBe(403);
    expect(res.body.code).toBe("platform_unsupported");
    fake.seed(`managedChannels/${KEY}`, { importedFromTwitch: { twitchUserId: "123456" } });
    res = await request(app()).post("/import/twitch/start").set(auth(altToken));
    expect(res.status).toBe(409);
    expect(res.body.code).toBe("already_imported");
  });

  it("GET /import/twitch says whether the channel imported", async () => {
    let res = await request(app()).get("/import/twitch").set(auth(altToken));
    expect(res.body).toMatchObject({ success: true, imported: false });
    fake.seed(`managedChannels/${KEY}`, { importedFromTwitch: { twitchUserId: "123456", at: { toDate: () => new Date("2026-03-01T00:00:00Z") } } });
    res = await request(app()).get("/import/twitch").set(auth(altToken));
    expect(res.body).toMatchObject({ imported: true, at: "2026-03-01T00:00:00.000Z" });
  });
});
