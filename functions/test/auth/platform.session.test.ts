/**
 * Platform behavior of the session layer and of Twitch-only routes:
 *   - a JWT with no platform claim is a Twitch session
 *   - an AltStream session is its own channel, never a Twitch channel with the same login
 *   - Twitch-only routes answer an AltStream session with platform_unsupported
 *   - Firestore-only routes serve an AltStream session under its as: key
 */

import express from "express";
import rateLimit from "express-rate-limit";
import request from "supertest";
import jwt from "jsonwebtoken";
import { authenticateApiRequest, createSessionToken } from "@/auth/jwt.middleware";
import { sameChannel, channelDocKey, botChannelName } from "@/utils/channelKey";

jest.mock("@/config/logger", () => ({
  logger: {
    error: jest.fn(),
    warn: jest.fn(),
    info: jest.fn(),
    debug: jest.fn(),
    child: jest.fn().mockReturnValue({ error: jest.fn(), warn: jest.fn(), info: jest.fn(), debug: jest.fn() }),
  },
}));

jest.mock("@/tokens", () => ({
  getValidTwitchTokenForUser: jest.fn().mockResolvedValue("mock-token"),
  clearUserTokens: jest.fn().mockResolvedValue(true),
}));

jest.mock("@/altstream/session", () => ({
  checkAltstreamSession: jest.fn().mockResolvedValue("ok"),
}));

jest.mock("@/twitch", () => ({
  ensureStreamEventSubscriptions: jest.fn().mockResolvedValue(undefined),
  deleteAllSubscriptionsForUser: jest.fn().mockResolvedValue({ deleted: 0, failed: 0 }),
  addModerator: jest.fn().mockResolvedValue({ success: true }),
  getUserIdFromUsername: jest.fn().mockResolvedValue("bot-user-id"),
  getChannelStreamLanguage: jest.fn().mockResolvedValue("fr"),
}));

const mockGet = jest.fn();
const mockSet = jest.fn().mockResolvedValue(undefined);
const mockDelete = jest.fn().mockResolvedValue(undefined);
const mockDoc = jest.fn().mockReturnValue({ get: mockGet, set: mockSet, update: jest.fn(), delete: mockDelete });
const mockCollection = jest.fn().mockReturnValue({ doc: mockDoc });

jest.mock("@/config/database", () => ({
  getDb: () => ({ collection: mockCollection }),
  FieldValue: { serverTimestamp: jest.fn(() => "SERVER_TIMESTAMP") },
}));

import botRouter from "@/api/bot.router";
import authStatusRouter from "@/api/authStatus.router";
import checkinRouter from "@/api/checkin.router";
import languageRouter from "@/api/language.router";
import { getValidTwitchTokenForUser } from "@/tokens";
import { getChannelStreamLanguage } from "@/twitch";

const JWT_SECRET = process.env.JWT_SECRET_KEY!;

const twitchToken = () => createSessionToken({ login: "bobby", userId: "123456", displayName: "Bobby" });
const altToken = () =>
  createSessionToken({ login: "bobby", userId: "as:3afbc509-b57a-44d8-98b1-dfa0586bb9a9", platform: "altstream", displayName: "Bobby" });

function createApp() {
  const app = express();
  app.use(express.json());
  app.use(rateLimit({ windowMs: 60000, max: 1000 }));
  app.use(authenticateApiRequest);
  app.use("/bot", botRouter);
  app.use("/auth", authStatusRouter);
  app.use("/checkin", checkinRouter);
  app.use("/language", languageRouter);
  return app;
}

function mockReqRes(headers: Record<string, string>) {
  const req: any = { headers, path: "/x", method: "GET" };
  const res: any = { status: jest.fn().mockReturnThis(), json: jest.fn() };
  const next = jest.fn();
  return { req, res, next };
}

describe("session token platform claim", () => {
  it("defaults to Twitch when the token has no platform claim", () => {
    // A token minted before AltStream support: no `platform` in the payload.
    const legacy = jwt.sign({ login: "bobby", userId: "123456", displayName: "Bobby" }, JWT_SECRET);
    const { req, res, next } = mockReqRes({ authorization: `Bearer ${legacy}` });
    authenticateApiRequest(req, res, next);
    expect(next).toHaveBeenCalled();
    expect(req.user.platform).toBe("twitch");
    expect(req.user.userId).toBe("123456");
  });

  it("does not add a platform claim to a Twitch token", () => {
    const decoded = jwt.decode(twitchToken()) as Record<string, unknown>;
    expect(decoded).not.toHaveProperty("platform");
  });

  it("round-trips an AltStream session with an as: userId and a bare login", () => {
    const { req, res, next } = mockReqRes({ authorization: `Bearer ${altToken()}` });
    authenticateApiRequest(req, res, next);
    expect(next).toHaveBeenCalled();
    expect(req.user).toMatchObject({ platform: "altstream", userId: "as:3afbc509-b57a-44d8-98b1-dfa0586bb9a9", login: "bobby" });
  });

  it.each([
    ["an unknown platform", { login: "bobby", userId: "123456", platform: "youtube" }],
    ["a twitch claim on an as: ID", { login: "bobby", userId: "as:usr_1", platform: "twitch" }],
    ["an altstream claim on a bare ID", { login: "bobby", userId: "123456", platform: "altstream" }],
    ["an as: ID with no claim", { login: "bobby", userId: "as:usr_1" }],
  ])("rejects %s", (_name, payload) => {
    const forged = jwt.sign({ ...payload, displayName: "B" }, JWT_SECRET);
    const { req, res, next } = mockReqRes({ authorization: `Bearer ${forged}` });
    authenticateApiRequest(req, res, next);
    expect(res.status).toHaveBeenCalledWith(401);
    expect(next).not.toHaveBeenCalled();
  });
});

describe("same login on two platforms", () => {
  const twitch = { userId: "123456", login: "bobby" };
  const alt = { userId: "as:3afbc509-b57a-44d8-98b1-dfa0586bb9a9", login: "bobby", platform: "altstream" as const };

  it("is two channels: a Twitch session is denied on the as: channel and the reverse", () => {
    expect(sameChannel(twitch, alt)).toBe(false);
    expect(sameChannel(alt, twitch)).toBe(false);
    expect(sameChannel(twitch, { userId: "123456" })).toBe(true);
    expect(sameChannel(alt, { userId: "as:3afbc509-b57a-44d8-98b1-dfa0586bb9a9" })).toBe(true);
  });

  it("gives them different Firestore keys and bot channel names", () => {
    expect(channelDocKey(twitch)).toBe("123456");
    expect(channelDocKey(alt)).toBe("as:3afbc509-b57a-44d8-98b1-dfa0586bb9a9");
    expect(botChannelName(twitch)).toBe("bobby");
    expect(botChannelName(alt)).toBe("as:bobby");
  });
});

describe("Twitch-only routes for an AltStream session", () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mockGet.mockResolvedValue({ exists: true, data: () => ({}) });
  });

  const expectUnsupported = (res: request.Response) => {
    expect(res.status).toBe(403);
    expect(res.body).toMatchObject({ success: false, code: "platform_unsupported", platform: "altstream" });
    expect(typeof res.body.message).toBe("string");
  };

  it("POST /auth/refresh answers platform_unsupported", async () => {
    const res = await request(createApp()).post("/auth/refresh").set("Authorization", `Bearer ${altToken()}`);
    expectUnsupported(res);
  });

  it("still lets a Twitch session reach those routes", async () => {
    const res = await request(createApp()).post("/auth/refresh").set("Authorization", `Bearer ${twitchToken()}`);
    expect(res.status).toBe(200);
  });
});

describe("routes that work for both platforms", () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mockGet.mockResolvedValue({ exists: false, data: () => undefined });
  });

  it("GET /auth/status returns the platform and capabilities for AltStream without calling Twitch", async () => {
    const res = await request(createApp()).get("/auth/status").set("Authorization", `Bearer ${altToken()}`);
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ success: true, isAuthenticated: true, needsReAuth: false, platform: "altstream" });
    expect(res.body.capabilities).toEqual({
      cheers: false, follows: false, vip: false, announcements: false,
      ads: false, followage: false, rewardCreate: false, sharedChat: false,
    });
    expect(getValidTwitchTokenForUser).not.toHaveBeenCalled();
  });

  it("GET /auth/status returns the platform and capabilities for Twitch", async () => {
    const res = await request(createApp()).get("/auth/status").set("Authorization", `Bearer ${twitchToken()}`);
    expect(res.status).toBe(200);
    expect(res.body.platform).toBe("twitch");
    expect(Object.values(res.body.capabilities).every(Boolean)).toBe(true);
    expect(getValidTwitchTokenForUser).toHaveBeenCalledWith("123456");
  });

  it("GET /bot/status reads the as: document and skips the Twitch token", async () => {
    const res = await request(createApp()).get("/bot/status").set("Authorization", `Bearer ${altToken()}`);
    expect(res.status).toBe(200);
    expect(mockDoc).toHaveBeenCalledWith("as:3afbc509-b57a-44d8-98b1-dfa0586bb9a9");
    expect(getValidTwitchTokenForUser).not.toHaveBeenCalled();
  });

  it("GET /language reads under the as: key and does not ask Twitch for a stream language", async () => {
    const res = await request(createApp()).get("/language").set("Authorization", `Bearer ${altToken()}`);
    expect(res.status).toBe(200);
    expect(mockDoc).toHaveBeenCalledWith("as:3afbc509-b57a-44d8-98b1-dfa0586bb9a9");
    expect(res.body.detected).toBeNull();
    expect(getChannelStreamLanguage).not.toHaveBeenCalled();
  });

  it("GET /language still detects the stream language for Twitch", async () => {
    const res = await request(createApp()).get("/language").set("Authorization", `Bearer ${twitchToken()}`);
    expect(res.status).toBe(200);
    expect(mockDoc).toHaveBeenCalledWith("123456");
    expect(res.body.detected).toBe("french");
  });
});
