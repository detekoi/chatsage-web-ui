/**
 * Internal (bot-facing) routes and the token layer under AltStream identifiers:
 * Twitch-only routes refuse them, and a login lookup never lands on an AltStream document.
 */

import express from "express";
import request from "supertest";

jest.mock("@/config/logger", () => ({
  logger: { error: jest.fn(), warn: jest.fn(), info: jest.fn(), debug: jest.fn() },
}));

const mockWhere = jest.fn();
const mockDoc = jest.fn();
const mockCollection = jest.fn((_name?: string) => ({ where: mockWhere, doc: mockDoc }));
jest.mock("@/config/database", () => ({
  getDb: () => ({ collection: (name: string) => mockCollection(name) }),
}));

jest.mock("@/tokens", () => ({
  getValidTwitchTokenForUser: jest.fn().mockResolvedValue("tok"),
}));

jest.mock("axios", () => ({
  __esModule: true,
  default: { get: jest.fn().mockResolvedValue({ data: { data: [] } }) },
}));

jest.mock("@/twitch", () => ({
  ensureAdBreakSubscription: jest.fn().mockResolvedValue(undefined),
  AdBreakPrerequisiteError: class extends Error {},
}));

import adsRouter from "@/internal/ads.router";
import eventsubRouter from "@/internal/eventsub.router";
import { getValidTwitchTokenForUser } from "@/tokens";
import { ensureAdBreakSubscription } from "@/twitch";

function snapshot(ids: string[]) {
  const docs = ids.map((id) => ({ id, data: () => ({ channelName: "bobby" }) }));
  return { empty: docs.length === 0, docs };
}

function app() {
  const a = express();
  a.use(express.json());
  a.use("/ads", adsRouter);
  a.use("/eventsub", eventsubRouter);
  return a;
}

beforeEach(() => {
  jest.clearAllMocks();
  mockWhere.mockReturnValue({ get: jest.fn().mockResolvedValue(snapshot([])), limit: jest.fn() });
});

describe("GET /ads/schedule", () => {
  it("refuses an as: channel name with platform_unsupported", async () => {
    const res = await request(app()).get("/ads/schedule").query({ channel: "as:bobby" });
    expect(res.status).toBe(400);
    expect(res.body).toMatchObject({ success: false, code: "platform_unsupported", platform: "altstream" });
    expect(mockWhere).not.toHaveBeenCalled();
  });

  it("skips an AltStream document that shares the login and uses the Twitch one", async () => {
    mockWhere.mockReturnValue({ get: jest.fn().mockResolvedValue(snapshot(["as:usr_1", "123456"])) });
    await request(app()).get("/ads/schedule").query({ channel: "bobby" });
    expect(getValidTwitchTokenForUser).toHaveBeenCalledWith("123456");
  });

  it("answers 404 when only an AltStream document has the login", async () => {
    mockWhere.mockReturnValue({ get: jest.fn().mockResolvedValue(snapshot(["as:usr_1"])) });
    const res = await request(app()).get("/ads/schedule").query({ channel: "bobby" });
    expect(res.status).toBe(404);
    expect(getValidTwitchTokenForUser).not.toHaveBeenCalled();
  });
});

describe("POST /eventsub/adbreak/ensure", () => {
  it("refuses an as: ID with platform_unsupported", async () => {
    const res = await request(app()).post("/eventsub/adbreak/ensure").send({ twitchUserId: "as:usr_1", adsEnabled: true });
    expect(res.status).toBe(400);
    expect(res.body.code).toBe("platform_unsupported");
    expect(ensureAdBreakSubscription).not.toHaveBeenCalled();
  });

  it("refuses an as: channel login", async () => {
    const res = await request(app()).post("/eventsub/adbreak/ensure").send({ channelLogin: "as:bobby", adsEnabled: true });
    expect(res.status).toBe(400);
    expect(res.body.code).toBe("platform_unsupported");
  });

  it("does not resolve a login to an AltStream document", async () => {
    mockWhere.mockReturnValue({ get: jest.fn().mockResolvedValue(snapshot(["as:usr_1"])) });
    const res = await request(app()).post("/eventsub/adbreak/ensure").send({ channelLogin: "bobby", adsEnabled: true });
    expect(res.status).toBe(400);
    expect(ensureAdBreakSubscription).not.toHaveBeenCalled();
  });

  it("still serves a Twitch ID", async () => {
    const res = await request(app()).post("/eventsub/adbreak/ensure").send({ twitchUserId: "123456", adsEnabled: true });
    expect(res.status).toBe(200);
    expect(ensureAdBreakSubscription).toHaveBeenCalledWith("123456", true);
  });
});

describe("token layer backstop", () => {
  it("never reads or writes a Twitch token document for an as: ID", async () => {
    jest.unmock("@/tokens");
    jest.resetModules();
    const { getValidTwitchTokenForUser: real, clearUserTokens } = jest.requireActual("@/tokens/token.service");
    await expect(real("as:usr_1")).rejects.toMatchObject({ code: "platform_unsupported", statusCode: 403 });
    mockCollection.mockClear();
    await expect(clearUserTokens("as:usr_1")).resolves.toBe(false);
    // The token layer reaches a document through collection().doc(), so those are the calls to watch.
    expect(mockCollection).not.toHaveBeenCalled();
    expect(mockDoc).not.toHaveBeenCalled();
    expect(mockWhere).not.toHaveBeenCalled();
  });
});
