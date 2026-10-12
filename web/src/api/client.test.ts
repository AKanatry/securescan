import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api, ApiError, refreshSession, setAccessToken, setSessionExpiredHandler } from "./client";

const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });

const tokenBody = (t: string) => ({ access_token: t, expires_in: 60, user: { id: "u", email: "a@b.c", display_name: "A", role: "user", created_at: "" } });

describe("api client", () => {
  const fetchMock = vi.fn();
  beforeEach(() => {
    fetchMock.mockReset();
    vi.stubGlobal("fetch", fetchMock);
    setAccessToken(null);
    setSessionExpiredHandler(null);
  });
  afterEach(() => vi.unstubAllGlobals());

  it("sends the bearer token and serialises query params (arrays repeat, empties are dropped)", async () => {
    setAccessToken("tok");
    fetchMock.mockResolvedValue(json({ items: [], total: 0, limit: 5, offset: 0 }));
    await api.findings("s1", { severity: ["high", "low"], q: "", status: undefined, limit: 5, new_only: true });
    const [url, init] = fetchMock.mock.calls[0]!;
    expect(url).toBe("/api/scans/s1/findings?severity=high&severity=low&limit=5&new_only=true");
    expect(init.headers.Authorization).toBe("Bearer tok");
  });

  it("parses structured API errors including field messages and Retry-After", async () => {
    fetchMock.mockResolvedValue(
      json({ error: { code: "validation_error", message: "bad", fields: [{ field: "email", message: "invalid" }] } }, 422, { "Retry-After": "7" }),
    );
    const err = await api.login("x", "y").catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(422);
    expect(err.code).toBe("validation_error");
    expect(err.fields[0]).toEqual({ field: "email", message: "invalid" });
    expect(err.retryAfter).toBe(7);
  });

  it("refreshes once on 401 and retries the original request with the new token", async () => {
    setAccessToken("old");
    fetchMock
      .mockResolvedValueOnce(json({ error: { message: "expired" } }, 401))
      .mockResolvedValueOnce(json(tokenBody("new")))
      .mockResolvedValueOnce(json([{ id: "p1" }]));
    const projects = await api.projects();
    expect(projects).toEqual([{ id: "p1" }]);
    expect(fetchMock.mock.calls[1]![0]).toBe("/api/auth/refresh");
    expect(fetchMock.mock.calls[1]![1].headers["X-Requested-With"]).toBe("securescan");
    expect(fetchMock.mock.calls[2]![1].headers.Authorization).toBe("Bearer new");
  });

  it("signals session expiry when the refresh fails", async () => {
    const expired = vi.fn();
    setSessionExpiredHandler(expired);
    setAccessToken("old");
    fetchMock.mockResolvedValueOnce(json({}, 401)).mockResolvedValueOnce(json({}, 401));
    await expect(api.projects()).rejects.toBeInstanceOf(ApiError);
    expect(expired).toHaveBeenCalledOnce();
  });

  it("shares a single refresh request between concurrent callers", async () => {
    fetchMock.mockImplementation(async () => {
      await new Promise((r) => setTimeout(r, 10));
      return json(tokenBody("shared"));
    });
    const [a, b, c] = await Promise.all([refreshSession(), refreshSession(), refreshSession()]);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(a).toBe(b);
    expect(b).toBe(c);
  });

  it("does not try to refresh for unauthenticated endpoints (login)", async () => {
    fetchMock.mockResolvedValue(json({ error: { message: "invalid e-mail or password" } }, 401));
    await expect(api.login("a", "b")).rejects.toThrow("invalid e-mail or password");
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("maps network failures to a friendly error and returns undefined for 204", async () => {
    fetchMock.mockRejectedValueOnce(new TypeError("failed to fetch"));
    await expect(api.projects()).rejects.toMatchObject({ status: 0, code: "network" });
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));
    await expect(api.deleteProject("x")).resolves.toBeUndefined();
  });
});
