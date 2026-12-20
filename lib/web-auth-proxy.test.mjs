import assert from "node:assert/strict";
import test, { after, before, beforeEach } from "node:test";
import { createJiti } from "jiti";
import { NextRequest } from "next/server.js";

const originalPassword = process.env.PI_WEB_PASSWORD;
const jiti = createJiti(import.meta.url, {
  alias: { "@": process.cwd() },
  interopDefault: true,
  moduleCache: false,
});
const { proxy } = await jiti.import("../proxy.ts");
const { createWebSessionToken } = await jiti.import("./web-auth.ts");
const { getAuthRetryAfterMs, recordAuthFailure, recordAuthSuccess } = await import("./auth-throttle.ts");

before(() => { process.env.PI_WEB_PASSWORD = "secret"; });
beforeEach(() => { recordAuthSuccess(); });
after(() => {
  recordAuthSuccess();
  if (originalPassword === undefined) delete process.env.PI_WEB_PASSWORD;
  else process.env.PI_WEB_PASSWORD = originalPassword;
});

function request(path, headers = {}) {
  return new NextRequest(`http://localhost${path}`, {
    headers: { Host: "localhost", ...headers },
  });
}

test("redirects page navigation to the login page and preserves its query", () => {
  const response = proxy(request("/?session=abc"));
  assert.equal(response.status, 307);
  assert.equal(response.headers.get("location"), "http://localhost/login?next=%2F%3Fsession%3Dabc");
});

test("accepts a signed session for pages", () => {
  const token = createWebSessionToken("secret");
  const response = proxy(request("/", { Cookie: `pi_web_session=${token}` }));
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("x-middleware-next"), "1");
});

test("keeps Basic Auth compatibility for APIs but not pages", () => {
  const authorization = `Basic ${Buffer.from("pi:secret").toString("base64")}`;
  assert.equal(proxy(request("/api/sessions", { Authorization: authorization })).status, 200);
  assert.equal(proxy(request("/", { Authorization: authorization })).status, 307);
  assert.equal(proxy(request("/api/sessions")).status, 401);
});

test("leaves the login endpoint reachable without a session", () => {
  assert.equal(proxy(request("/login")).status, 200);
  assert.equal(proxy(request("/api/web-auth")).status, 200);
});

function basic(password) {
  return `Basic ${Buffer.from(`pi:${password}`).toString("base64")}`;
}

test("a wrong Basic password blocks further attempts, even with the right password", () => {
  assert.equal(proxy(request("/api/sessions", { Authorization: basic("guess") })).status, 401);
  assert.ok(getAuthRetryAfterMs() > 0);

  for (const path of ["/api/sessions", "/api/web-auth"]) {
    const response = proxy(request(path, { Authorization: basic("secret") }));
    assert.equal(response.status, 429, path);
    assert.equal(response.headers.get("retry-after"), "1");
    assert.equal(response.headers.get("cache-control"), "no-store");
  }
});

test("GET /api/web-auth cannot be used to check Basic passwords without the throttle", () => {
  assert.equal(proxy(request("/api/web-auth", { Authorization: basic("guess") })).status, 200);
  assert.ok(getAuthRetryAfterMs() > 0);
  assert.equal(proxy(request("/api/web-auth", { Authorization: basic("guess-2") })).status, 429);
});

test("a signed session keeps working while Basic attempts are blocked", () => {
  proxy(request("/api/sessions", { Authorization: basic("guess") }));
  const token = createWebSessionToken("secret");
  const response = proxy(request("/api/sessions", {
    Authorization: basic("guess"),
    Cookie: `pi_web_session=${token}`,
  }));
  assert.equal(response.status, 200);
  assert.equal(response.headers.get("x-middleware-next"), "1");
});

test("only Basic credentials count as password attempts", () => {
  assert.equal(proxy(request("/api/sessions", { Authorization: "Bearer token" })).status, 401);
  assert.equal(getAuthRetryAfterMs(), 0);
});

test("a Basic success does not reset earlier failures", () => {
  recordAuthFailure(Date.now() - 2_000);
  assert.equal(getAuthRetryAfterMs(), 0);
  assert.equal(proxy(request("/api/sessions", { Authorization: basic("secret") })).status, 200);

  assert.equal(proxy(request("/api/sessions", { Authorization: basic("guess") })).status, 401);
  // The second failure in a row doubles the block instead of starting over.
  assert.ok(getAuthRetryAfterMs() > 1_000);
});

test("an OIDC-only server accepts its signed session and leaves the login routes open", () => {
  const saved = {
    password: process.env.PI_WEB_PASSWORD,
    issuer: process.env.PI_WEB_OIDC_ISSUER,
    clientId: process.env.PI_WEB_OIDC_CLIENT_ID,
    clientSecret: process.env.PI_WEB_OIDC_CLIENT_SECRET,
    sessionSecret: process.env.PI_WEB_SESSION_SECRET,
  };
  delete process.env.PI_WEB_PASSWORD;
  delete process.env.PI_WEB_SESSION_SECRET;
  process.env.PI_WEB_OIDC_ISSUER = "https://auth.example/application/o/pi-web/";
  process.env.PI_WEB_OIDC_CLIENT_ID = "pi-web";
  process.env.PI_WEB_OIDC_CLIENT_SECRET = "oidc-client-secret";
  try {
    const token = createWebSessionToken("oidc-client-secret");
    assert.equal(proxy(request("/", { Cookie: `pi_web_session=${token}` })).status, 200);
    assert.equal(proxy(request("/login")).status, 200);
    assert.equal(proxy(request("/api/web-auth")).status, 200);
    assert.equal(proxy(request("/api/web-auth/oidc/login")).status, 200);
    assert.equal(proxy(request("/api/web-auth/oidc/callback")).status, 200);

    const unauthenticated = proxy(request("/api/sessions"));
    assert.equal(unauthenticated.status, 401);
    assert.equal(unauthenticated.headers.has("www-authenticate"), false);
    assert.equal(proxy(request("/?session=abc")).status, 307);

    // No password is configured, so a Basic header is neither accepted nor throttled.
    assert.equal(proxy(request("/api/sessions", { Authorization: basic("secret") })).status, 401);
    assert.equal(getAuthRetryAfterMs(), 0);
  } finally {
    recordAuthSuccess();
    if (saved.password === undefined) delete process.env.PI_WEB_PASSWORD;
    else process.env.PI_WEB_PASSWORD = saved.password;
    delete process.env.PI_WEB_OIDC_ISSUER;
    delete process.env.PI_WEB_OIDC_CLIENT_ID;
    delete process.env.PI_WEB_OIDC_CLIENT_SECRET;
    if (saved.issuer !== undefined) process.env.PI_WEB_OIDC_ISSUER = saved.issuer;
    if (saved.clientId !== undefined) process.env.PI_WEB_OIDC_CLIENT_ID = saved.clientId;
    if (saved.clientSecret !== undefined) process.env.PI_WEB_OIDC_CLIENT_SECRET = saved.clientSecret;
    if (saved.sessionSecret !== undefined) process.env.PI_WEB_SESSION_SECRET = saved.sessionSecret;
  }
});

test("PI_WEB_SESSION_SECRET signs every session, whichever way the user signed in", () => {
  const saved = process.env.PI_WEB_SESSION_SECRET;
  process.env.PI_WEB_SESSION_SECRET = "explicit-session-secret";
  try {
    const token = createWebSessionToken("explicit-session-secret");
    assert.equal(proxy(request("/", { Cookie: `pi_web_session=${token}` })).status, 200);
    const wrong = createWebSessionToken("secret");
    assert.equal(proxy(request("/", { Cookie: `pi_web_session=${wrong}` })).status, 307);
  } finally {
    if (saved === undefined) delete process.env.PI_WEB_SESSION_SECRET;
    else process.env.PI_WEB_SESSION_SECRET = saved;
  }
});
