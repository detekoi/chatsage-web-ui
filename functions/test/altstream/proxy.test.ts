/**
 * Tests for altstream/proxy.ts
 */

import axios from "axios";

jest.mock("axios");
jest.mock("@/config/logger", () => ({
  logger: { error: jest.fn(), warn: jest.fn(), info: jest.fn(), debug: jest.fn() },
}));

const mockRequest = axios.request as jest.MockedFunction<typeof axios.request>;

async function load(env: { url?: string; secret?: string; secretName?: string }) {
  jest.resetModules();
  jest.doMock("@/config/constants", () => ({
    ...jest.requireActual("@/config/constants"),
    ALTSTREAM_PROXY_URL: env.url ?? "",
    ALTSTREAM_PROXY_ADMIN_SECRET: env.secret ?? "",
    ALTSTREAM_PROXY_ADMIN_SECRET_NAME: env.secretName ?? "",
  }));
  jest.doMock("@/utils/secrets", () => ({ getSecret: jest.fn().mockResolvedValue("from-secret-manager\n") }));
  const axiosModule = (await import("axios")).default as unknown as { request: jest.Mock };
  const proxy = await import("@/altstream/proxy");
  return { proxy, request: axiosModule.request };
}

beforeEach(() => jest.clearAllMocks());

describe("proxy", () => {
  it("PUTs the token with the admin secret header", async () => {
    const { proxy, request } = await load({ url: "http://proxy.local/", secret: "s3cret" });
    request.mockResolvedValue({ status: 200 });
    const result = await proxy.registerSubscription("par fait", "as_bot_x");
    expect(result).toEqual({ ok: true });
    expect(request).toHaveBeenCalledWith(expect.objectContaining({
      method: "PUT",
      url: "http://proxy.local/altstream/subscriptions/sage/par%20fait",
      data: { botToken: "as_bot_x" },
      headers: expect.objectContaining({ "X-Wildcat-Admin-Secret": "s3cret" }),
      timeout: 10_000,
    }));
  });

  it("DELETEs with no body, and counts a 404 as done", async () => {
    const { proxy, request } = await load({ url: "http://proxy.local", secret: "s3cret" });
    request.mockResolvedValue({ status: 404 });
    expect(await proxy.removeSubscription("bob")).toEqual({ ok: true });
    expect(request.mock.calls[0][0]).toMatchObject({ method: "DELETE" });
    expect(request.mock.calls[0][0]).not.toHaveProperty("data");
  });

  it("reports a refusal or a network failure as not ok, without the token", async () => {
    const { proxy, request } = await load({ url: "http://proxy.local", secret: "s3cret" });
    request.mockResolvedValueOnce({ status: 500 });
    expect(await proxy.registerSubscription("bob", "as_bot_x")).toEqual({ ok: false, error: "status_500" });
    request.mockRejectedValueOnce(Object.assign(new Error("boom as_bot_x"), { code: "ECONNREFUSED" }));
    expect(await proxy.registerSubscription("bob", "as_bot_x")).toEqual({ ok: false, error: "unreachable" });
  });

  it("skips the call with a warning when the URL or the secret is not set", async () => {
    let loaded = await load({});
    expect(await loaded.proxy.registerSubscription("bob", "as_bot_x")).toEqual({ ok: true, skipped: true });
    expect(loaded.request).not.toHaveBeenCalled();
    loaded = await load({ url: "http://proxy.local" });
    expect(await loaded.proxy.removeSubscription("bob")).toEqual({ ok: true, skipped: true });
    expect(loaded.request).not.toHaveBeenCalled();
  });

  it("reads the secret from Secret Manager when a path is set", async () => {
    const { proxy, request } = await load({ url: "http://proxy.local", secretName: "projects/p/secrets/s" });
    request.mockResolvedValue({ status: 200 });
    await proxy.registerSubscription("bob", "as_bot_x");
    expect(request.mock.calls[0][0].headers["X-Wildcat-Admin-Secret"]).toBe("from-secret-manager");
  });
});

void mockRequest;
