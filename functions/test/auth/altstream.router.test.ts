/**
 * Tests for POST /auth/altstream/token (auth/altstream.router.ts)
 */

import express from "express";
import request from "supertest";
import jwt from "jsonwebtoken";
import { FakeFirestore } from "../helpers/fakeFirestore";

jest.mock("@/config/logger", () => ({
  logger: { error: jest.fn(), warn: jest.fn(), info: jest.fn(), debug: jest.fn() },
}));

const fake = new FakeFirestore();
jest.mock("@/config/database", () => ({
  getDb: () => fake,
  FieldValue: { serverTimestamp: () => "SERVER_TIMESTAMP" },
}));

jest.mock("@/altstream/client", () => ({
  ...jest.requireActual("@/altstream/client"),
  lookupBotToken: jest.fn(),
  getUser: jest.fn(),
}));
jest.mock("@/altstream/proxy", () => ({
  registerSubscription: jest.fn().mockResolvedValue({ ok: true }),
  removeSubscription: jest.fn().mockResolvedValue({ ok: true }),
}));

import altstreamRouter from "@/auth/altstream.router";
import { altstreamLoginLimiter, altstreamLoginGlobalLimiter } from "@/config/middleware";
import { lookupBotToken, getUser } from "@/altstream/client";
import { registerSubscription } from "@/altstream/proxy";
import { logger } from "@/config/logger";

const mockLookup = lookupBotToken as jest.MockedFunction<typeof lookupBotToken>;
const mockGetUser = getUser as jest.MockedFunction<typeof getUser>;

const TOKEN = "as_bot_" + "0123456789abcdef".repeat(3);
const OWNER_ID = "3afbc509-b57a-44d8-98b1-dfa0586bb9a9";
const KEY = `as:${OWNER_ID}`;

function app(...middleware: express.RequestHandler[]) {
  const a = express();
  a.use(express.json());
  a.use("/auth/altstream", ...middleware, altstreamRouter);
  return a;
}

const post = (a: express.Express, body: unknown = { token: TOKEN }) =>
  request(a).post("/auth/altstream/token").send(body as object);

beforeEach(() => {
  jest.clearAllMocks();
  fake.store.clear();
  mockLookup.mockResolvedValue({
    id: "cbt_1", channel: "parfaitfair", botName: "WildcatBot", tokenPrefix: "as_bot_01234567...",
    createdById: OWNER_ID, createdAt: null, revokedAt: null,
  });
  mockGetUser.mockResolvedValue({ id: OWNER_ID, displayName: "ParfaitFair", channelName: "parfaitfair", roles: { broadcaster: true } });
});

describe("POST /auth/altstream/token", () => {
  it("signs in an approved channel: creates the managed doc, stores the token, returns an altstream session", async () => {
    fake.seed("altstreamApprovals/parfaitfair", { approvedAt: "x" });

    const res = await post(app());

    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ success: true, platform: "altstream", user_login: "parfaitfair", user_id: KEY, display_name: "ParfaitFair" });
    const decoded = jwt.verify(res.body.session_token, process.env.JWT_SECRET_KEY!) as Record<string, unknown>;
    expect(decoded).toMatchObject({ login: "parfaitfair", userId: KEY, platform: "altstream" });

    expect(fake.read(`managedChannels/${KEY}`)).toMatchObject({
      platform: "altstream",
      platformUserId: OWNER_ID,
      channelName: "parfaitfair",
      displayName: "ParfaitFair",
      isActive: false,
    });
    expect(fake.read(`managedChannels/${KEY}`)).not.toHaveProperty("twitchUserId");
    expect(fake.read(`users/${KEY}/private/altstream`)).toMatchObject({
      botToken: TOKEN, botName: "WildcatBot", tokenId: "cbt_1", tokenPrefix: "as_bot_01234567...", verifiedAt: "SERVER_TIMESTAMP",
    });
  });

  it("uses the approval up: a deleted channel cannot sign in again with the old approval", async () => {
    fake.seed("altstreamApprovals/parfaitfair", { approvedAt: "x" });
    expect((await post(app())).status).toBe(200);
    expect(fake.read("altstreamApprovals/parfaitfair")).toBeUndefined();

    // An admin revokes the channel.
    fake.store.delete(`managedChannels/${KEY}`);
    const res = await post(app());
    expect(res.status).toBe(403);
    expect(res.body).toMatchObject({ success: false, code: "not_authorized" });
    expect(fake.read(`managedChannels/${KEY}`)).toBeUndefined();
  });

  it("answers not_authorized and stores nothing for a channel with no approval and no managed doc", async () => {
    const res = await post(app());
    expect(res.status).toBe(403);
    expect(res.body).toMatchObject({ success: false, code: "not_authorized" });
    expect(res.body).not.toHaveProperty("session_token");
    expect(fake.store.size).toBe(0);
  });

  it("lets an existing managed channel in without an approval, and keeps its isActive", async () => {
    fake.seed(`managedChannels/${KEY}`, { platform: "altstream", isActive: true, channelName: "old" });
    const res = await post(app());
    expect(res.status).toBe(200);
    expect(fake.read(`managedChannels/${KEY}`)).toMatchObject({ isActive: true, channelName: "parfaitfair" });
  });

  it("gives the proxy a new token when the bot is on and the token changed", async () => {
    fake.seed(`managedChannels/${KEY}`, { isActive: true });
    fake.seed(`users/${KEY}/private/altstream`, { botToken: "as_bot_old", tokenId: "cbt_0" });
    await post(app());
    expect(registerSubscription).toHaveBeenCalledWith("parfaitfair", TOKEN);
  });

  it("does not touch the proxy when the bot is off", async () => {
    fake.seed(`managedChannels/${KEY}`, { isActive: false });
    await post(app());
    expect(registerSubscription).not.toHaveBeenCalled();
  });

  it.each([
    ["malformed", { token: "nope" }, 400, "malformed_token"],
    ["no token", {}, 400, "malformed_token"],
  ])("refuses a %s token", async (_name, body, status, code) => {
    const res = await post(app(), body);
    expect(res.status).toBe(status);
    expect(res.body.code).toBe(code);
  });

  it("refuses a revoked token", async () => {
    mockLookup.mockResolvedValue({ id: "cbt_1", channel: "parfaitfair", botName: null, tokenPrefix: null, createdById: OWNER_ID, createdAt: null, revokedAt: "2026-01-01" });
    const res = await post(app());
    expect(res.status).toBe(401);
    expect(res.body.code).toBe("token_revoked");
  });

  it("refuses a body that is not JSON", async () => {
    const res = await request(app()).post("/auth/altstream/token").type("form").send({ token: TOKEN });
    expect(res.status).toBe(415);
  });

  it("never logs the token", async () => {
    fake.seed("altstreamApprovals/parfaitfair", {});
    await post(app());
    mockLookup.mockResolvedValue(null);
    await post(app());
    for (const level of ["error", "warn", "info", "debug"] as const) {
      expect(JSON.stringify((logger[level] as jest.Mock).mock.calls)).not.toContain(TOKEN);
    }
  });

  it("limits sign-in attempts per IP to 5 a minute", async () => {
    const a = app(altstreamLoginLimiter);
    const statuses: number[] = [];
    for (let i = 0; i < 6; i += 1) statuses.push((await post(a, { token: "nope" })).status);
    expect(statuses.slice(0, 5)).toEqual([400, 400, 400, 400, 400]);
    expect(statuses[5]).toBe(429);
    const last = await post(a, { token: "nope" });
    expect(last.body).toMatchObject({ success: false });
    expect(typeof last.body.message).toBe("string");
  });

  it("caps sign-ins for the whole service", async () => {
    const a = app(altstreamLoginGlobalLimiter);
    let last = 0;
    for (let i = 0; i < 31; i += 1) last = (await post(a, { token: "nope" })).status;
    expect(last).toBe(429);
  });
});
