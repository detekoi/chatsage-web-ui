/**
 * Import from Twitch: the start of the OAuth round trip, the callback with intent=import, and the
 * copy in altstream/importTwitch.ts.
 */

import express from "express";
import request from "supertest";
import axios from "axios";
import { FakeFirestore } from "../helpers/fakeFirestore";

jest.mock("axios");
jest.mock("@/config/logger", () => ({
  logger: { error: jest.fn(), warn: jest.fn(), info: jest.fn(), debug: jest.fn() },
}));

const fake = new FakeFirestore();
jest.mock("@/config/database", () => ({
  getDb: () => fake,
  FieldValue: { serverTimestamp: () => "SERVER_TIMESTAMP" },
}));
jest.mock("@/auth/jwt.middleware", () => {
  const actual = jest.requireActual("@/auth/jwt.middleware");
  return { ...actual, createSessionToken: jest.fn(actual.createSessionToken) };
});
jest.mock("@/tokens/firestoreRefreshToken.service", () => ({
  storeTwitchRefreshToken: jest.fn().mockResolvedValue(undefined),
}));

import oauthRouter from "@/auth/oauth.router";
import { STATE_COOKIE_NAME } from "@/auth/state";
import { createImportTicket, readImportTicket } from "@/auth/importTicket";
import { createSessionToken } from "@/auth/jwt.middleware";
import { storeTwitchRefreshToken } from "@/tokens/firestoreRefreshToken.service";
import { importTwitchChannel, IMPORT_SPECS } from "@/altstream/importTwitch";

const mockPost = axios.post as jest.MockedFunction<typeof axios.post>;
const mockGet = axios.get as jest.MockedFunction<typeof axios.get>;

const OWNER_ID = "3afbc509-b57a-44d8-98b1-dfa0586bb9a9";
const KEY = `as:${OWNER_ID}`;
const TWITCH_ID = "123456";

function app() {
  const a = express();
  a.use(express.json());
  a.use("/", oauthRouter);
  return a;
}

function seedTwitchChannel() {
  fake.seed(`customCommands/${TWITCH_ID}`, { channelName: "bobby", updatedAt: "t" });
  fake.seed(`customCommands/${TWITCH_ID}/commands/hello`, { response: "hi $(user)", type: "text" });
  fake.seed(`customCommands/${TWITCH_ID}/commands/discord`, { response: "join", type: "text" });
  fake.seed(`customCommands/${TWITCH_ID}/checkinConfig/settings`, { enabled: true, rewardId: "tw-reward", title: "Daily", cost: 100, responseTemplate: "in!", useAi: true, aiPrompt: "p" });
  fake.seed(`customCommands/${TWITCH_ID}/checkinCounters/777`, { count: 9 });
  fake.seed(`channelCommands/${TWITCH_ID}`, { channelName: "bobby", disabled: ["trivia"] });
  fake.seed(`channelTimers/${TWITCH_ID}`, { channelName: "bobby" });
  fake.seed(`channelTimers/${TWITCH_ID}/timers/promo`, { response: "buy", intervalMinutes: 30 });
  fake.seed(`autoChatConfigs/${TWITCH_ID}`, { mode: "low" });
  fake.seed(`channelLanguages/${TWITCH_ID}`, { language: "french" });
  fake.seed(`channelResponseStyles/${TWITCH_ID}`, { deslop: true, channelName: "bobby" });
  fake.seed(`channelPersonas/${TWITCH_ID}`, { twitchUserId: TWITCH_ID, channelName: "bobby", instructions: "be kind" });
  fake.seed(`triviaGameConfigs/${TWITCH_ID}`, { difficulty: "hard" });
  fake.seed(`timedGameConfigs/${TWITCH_ID}`, { enabled: true, intervalMinutes: 30, lastRunAt: "x", lastGame: "geo" });
  fake.seed(`channelQuotes/${TWITCH_ID}`, { nextId: 3 });
  fake.seed(`channelQuotes/${TWITCH_ID}/items/1`, { text: "wow", saidBy: "someone" });
  // Things that must never be copied.
  fake.seed(`users/${TWITCH_ID}/private/oauth`, { refreshToken: "secret" });
  fake.seed(`channelMemories/${TWITCH_ID}`, { channelName: "bobby" });
  fake.seed(`channelMemories/${TWITCH_ID}/items/1`, { subjectIds: { "777": "viewer" } });
  fake.seed(`triviaPlayerStats/${TWITCH_ID}`, { x: 1 });
  fake.seed("userTranslations/777", { x: 1 });
}

beforeEach(() => {
  jest.clearAllMocks();
  fake.store.clear();
  fake.seed(`managedChannels/${KEY}`, { platform: "altstream", platformUserId: OWNER_ID, channelName: "parfaitfair", isActive: false });
  fake.seed(`managedChannels/${TWITCH_ID}`, { twitchUserId: TWITCH_ID, channelName: "bobby", isActive: true });
});

describe("import ticket", () => {
  it("round-trips an AltStream user and refuses anything else", () => {
    expect(readImportTicket(createImportTicket(KEY))).toBe(KEY);
    expect(readImportTicket("garbage")).toBeNull();
    expect(readImportTicket(undefined)).toBeNull();
    // A normal session token is not a ticket.
    const { createSessionToken: realSign } = jest.requireActual("@/auth/jwt.middleware");
    expect(readImportTicket(realSign({ login: "parfaitfair", userId: KEY, platform: "altstream", displayName: "x" }))).toBeNull();
  });

  it("cannot be used as a session token", async () => {
    const { authenticateApiRequest } = jest.requireActual("@/auth/jwt.middleware");
    const res: any = { status: jest.fn().mockReturnThis(), json: jest.fn() };
    const next = jest.fn();
    authenticateApiRequest({ headers: { authorization: `Bearer ${createImportTicket(KEY)}` }, path: "/" } as never, res, next);
    expect(next).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(401);
  });
});

describe("GET /twitch?intent=import", () => {
  it("starts Twitch OAuth with no scopes and binds the AltStream user into the state cookie", async () => {
    const res = await request(app()).get("/twitch").query({ intent: "import", ticket: createImportTicket(KEY) });
    expect(res.status).toBe(302);
    const location = new URL(res.headers.location);
    expect(location.hostname).toBe("id.twitch.tv");
    expect(location.searchParams.get("scope")).toBe("");
    const cookie = (res.headers["set-cookie"] as unknown as string[]).find((c) => c.startsWith(`${STATE_COOKIE_NAME}=`)) as string;
    const stored = JSON.parse(decodeURIComponent(cookie.split(";")[0].split("=").slice(1).join("=")));
    expect(stored.p).toEqual({ r: "/", i: "import", u: KEY });
  });

  it("sends a bad or expired ticket back to the dashboard with a failed flag, not to Twitch", async () => {
    const res = await request(app()).get("/twitch").query({ intent: "import", ticket: "nope" });
    expect(res.status).toBe(302);
    expect(res.headers.location).toContain("/dashboard.html");
    expect(res.headers.location).toContain("import=failed");
    expect(res.headers.location).toContain("reason=expired");
  });
});

describe("GET /twitch/callback with intent=import", () => {
  async function callback(a: express.Express) {
    const start = await request(a).get("/twitch").query({ intent: "import", ticket: createImportTicket(KEY) });
    const nonce = new URL(start.headers.location).searchParams.get("state") as string;
    const cookie = ((start.headers["set-cookie"] as unknown as string[]).find((c) => c.startsWith(`${STATE_COOKIE_NAME}=`)) as string).split(";")[0];
    return request(a).get("/twitch/callback").set("Cookie", cookie).query({ code: "good-code", state: nonce });
  }

  beforeEach(() => {
    mockPost.mockResolvedValue({ data: { access_token: "a", refresh_token: "r" } } as never);
    mockGet.mockImplementation((async (url: string) =>
      url.includes("helix/users") ?
        { data: { data: [{ id: TWITCH_ID, login: "bobby", display_name: "Bobby", email: "b@x" }] } } :
        { data: {} }) as never);
    seedTwitchChannel();
  });

  it("copies the setup, marks the channel, redirects with ok, and makes no Twitch session", async () => {
    const res = await callback(app());

    expect(res.status).toBe(302);
    const target = new URL(res.headers.location);
    expect(target.pathname).toBe("/dashboard.html");
    expect(target.searchParams.get("import")).toBe("ok");
    expect(Number(target.searchParams.get("copied"))).toBeGreaterThan(5);

    // No session, no stored token, no exchange code.
    expect(createSessionToken).not.toHaveBeenCalled();
    expect(storeTwitchRefreshToken).not.toHaveBeenCalled();
    expect(res.headers.location).not.toContain("code=");
    expect(res.headers.location).not.toContain("session_token");
    expect((await fake.collection("authExchangeCodes").get()).empty).toBe(true);

    expect(fake.read(`managedChannels/${KEY}`)).toMatchObject({ importedFromTwitch: { twitchUserId: TWITCH_ID, at: "SERVER_TIMESTAMP" } });
    // The Twitch channel's own managed doc is untouched.
    expect(fake.read(`managedChannels/${TWITCH_ID}`)).toEqual({ twitchUserId: TWITCH_ID, channelName: "bobby", isActive: true });
  });

  it("refuses a state cookie that this server did not write, and copies nothing", async () => {
    // A caller writes the cookie by hand: it picks the nonce and names a channel that is not its own.
    const nonce = "a".repeat(64);
    const forged = encodeURIComponent(JSON.stringify({ n: nonce, p: { r: "/", i: "import", u: KEY } }));
    const res = await request(app()).get("/twitch/callback")
      .set("Cookie", `${STATE_COOKIE_NAME}=${forged}`).query({ code: "good-code", state: nonce });

    expect(res.status).toBe(302);
    expect(res.headers.location).toContain("error=invalid_state");
    expect(mockPost).not.toHaveBeenCalled();
    expect(fake.read(`managedChannels/${KEY}`)).not.toHaveProperty("importedFromTwitch");
    expect(fake.read(`customCommands/${KEY}`)).toBeUndefined();
  });

  it("refuses a real state cookie whose import target was changed", async () => {
    const a = app();
    const start = await request(a).get("/twitch").query({ intent: "import", ticket: createImportTicket(KEY) });
    const nonce = new URL(start.headers.location).searchParams.get("state") as string;
    const raw = ((start.headers["set-cookie"] as unknown as string[]).find((c) => c.startsWith(`${STATE_COOKIE_NAME}=`)) as string).split(";")[0];
    const stored = JSON.parse(decodeURIComponent(raw.split("=").slice(1).join("=")));
    stored.p.u = "as:11111111-2222-3333-4444-555555555555";
    const res = await request(a).get("/twitch/callback")
      .set("Cookie", `${STATE_COOKIE_NAME}=${encodeURIComponent(JSON.stringify(stored))}`).query({ code: "good-code", state: nonce });

    expect(res.headers.location).toContain("error=invalid_state");
    expect(mockPost).not.toHaveBeenCalled();
  });

  it("goes back to the dashboard with a failed flag when Twitch denies the login", async () => {
    const a = app();
    const start = await request(a).get("/twitch").query({ intent: "import", ticket: createImportTicket(KEY) });
    const nonce = new URL(start.headers.location).searchParams.get("state") as string;
    const cookie = ((start.headers["set-cookie"] as unknown as string[]).find((c) => c.startsWith(`${STATE_COOKIE_NAME}=`)) as string).split(";")[0];
    const res = await request(a).get("/twitch/callback").set("Cookie", cookie).query({ error: "access_denied", state: nonce });
    expect(res.headers.location).toContain("/dashboard.html");
    expect(res.headers.location).toContain("reason=denied");
    expect(createSessionToken).not.toHaveBeenCalled();
  });

  it("reports an error and copies nothing when the Twitch exchange fails", async () => {
    mockPost.mockRejectedValue(new Error("boom"));
    const res = await callback(app());
    expect(res.headers.location).toContain("import=failed");
    expect(res.headers.location).toContain("reason=error");
    expect(fake.read(`customCommands/${KEY}`)).toBeUndefined();
  });
});

describe("importTwitchChannel", () => {
  beforeEach(seedTwitchChannel);

  const run = () => importTwitchChannel(fake as never, { twitchUserId: TWITCH_ID, altstreamUserId: KEY });

  it("copies the channel documents and their allowed subcollections to the as: key", async () => {
    const result = await run();
    expect(result.ok).toBe(true);

    expect(fake.read(`customCommands/${KEY}`)).toMatchObject({ channelName: "parfaitfair" });
    expect(fake.read(`customCommands/${KEY}/commands/hello`)).toEqual({ response: "hi $(user)", type: "text" });
    expect(fake.read(`customCommands/${KEY}/commands/discord`)).toBeDefined();
    expect(fake.read(`channelCommands/${KEY}`)).toMatchObject({ disabled: ["trivia"], channelName: "parfaitfair" });
    expect(fake.read(`channelTimers/${KEY}/timers/promo`)).toMatchObject({ response: "buy" });
    expect(fake.read(`autoChatConfigs/${KEY}`)).toEqual({ mode: "low" });
    expect(fake.read(`channelLanguages/${KEY}`)).toEqual({ language: "french" });
    expect(fake.read(`channelResponseStyles/${KEY}`)).toEqual({ deslop: true, channelName: "parfaitfair" });
    expect(fake.read(`triviaGameConfigs/${KEY}`)).toEqual({ difficulty: "hard" });
    expect(fake.read(`channelQuotes/${KEY}/items/1`)).toEqual({ text: "wow", saidBy: "someone" });
  });

  it("swaps the Twitch id in a persona for the platform fields", async () => {
    await run();
    const persona = fake.read(`channelPersonas/${KEY}`);
    expect(persona).toMatchObject({ platform: "altstream", platformUserId: OWNER_ID, instructions: "be kind", channelName: "parfaitfair" });
    expect(persona).not.toHaveProperty("twitchUserId");
  });

  it("drops the Twitch reward, title and cost from the check-in config and switches it off", async () => {
    await run();
    const config = fake.read(`customCommands/${KEY}/checkinConfig/settings`);
    expect(config).toMatchObject({ enabled: false, responseTemplate: "in!", useAi: true, aiPrompt: "p" });
    expect(config).not.toHaveProperty("rewardId");
    expect(config).not.toHaveProperty("title");
    expect(config).not.toHaveProperty("cost");
  });

  it("drops the run state of timed games", async () => {
    await run();
    expect(fake.read(`timedGameConfigs/${KEY}`)).toEqual({ enabled: true, intervalMinutes: 30 });
  });

  it("never copies tokens, memories, chatter data or check-in counters", async () => {
    await run();
    const copied = [...fake.store.keys()].filter((path) => path.includes(KEY));
    for (const path of copied) {
      expect(path).not.toMatch(/^users\//);
      expect(path).not.toMatch(/^channelMemor/);
      expect(path).not.toMatch(/PlayerStats|GameHistory|userTranslations|checkinCounters/);
    }
    expect(fake.read(`users/${KEY}/private/oauth`)).toBeUndefined();
  });

  it("skips a destination document that already exists and keeps its data", async () => {
    fake.seed(`autoChatConfigs/${KEY}`, { mode: "high" });
    fake.seed(`customCommands/${KEY}/commands/hello`, { response: "mine" });
    const result = await run();
    expect(result.skipped).toBeGreaterThanOrEqual(2);
    expect(fake.read(`autoChatConfigs/${KEY}`)).toEqual({ mode: "high" });
    expect(fake.read(`customCommands/${KEY}/commands/hello`)).toEqual({ response: "mine" });
    expect(fake.read(`customCommands/${KEY}/commands/discord`)).toBeDefined();
  });

  it("only reads the Twitch channel", async () => {
    const before = JSON.stringify([...fake.store.entries()].filter(([path]) => !path.includes(KEY)));
    await run();
    const after = JSON.stringify([...fake.store.entries()].filter(([path]) => !path.includes(KEY)));
    expect(after).toBe(before);
  });

  it("refuses a second import, a missing channel and bad ids", async () => {
    expect((await run()).ok).toBe(true);
    expect(await run()).toMatchObject({ ok: false, reason: "already_imported" });
    fake.store.delete(`managedChannels/${KEY}`);
    expect(await run()).toMatchObject({ ok: false, reason: "channel_missing" });
    expect(await importTwitchChannel(fake as never, { twitchUserId: "bobby", altstreamUserId: KEY })).toMatchObject({ reason: "invalid_ids" });
    expect(await importTwitchChannel(fake as never, { twitchUserId: TWITCH_ID, altstreamUserId: TWITCH_ID })).toMatchObject({ reason: "invalid_ids" });
  });

  it("lists only collections the dashboard and the bot share", () => {
    expect(IMPORT_SPECS.map((spec) => spec.collection)).toEqual(expect.arrayContaining([
      "customCommands", "channelCommands", "channelTimers", "autoChatConfigs", "channelLanguages",
      "channelResponseStyles", "channelPersonas", "triviaGameConfigs", "geoGameConfigs", "riddleGameConfigs",
      "timedGameConfigs", "channelQuotes",
    ]));
  });
});
