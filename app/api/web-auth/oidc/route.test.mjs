import assert from "node:assert/strict";
import { createSign, generateKeyPairSync } from "node:crypto";
import test, { after, before, beforeEach } from "node:test";
import { createJiti } from "jiti";
import { NextRequest } from "next/server.js";

const savedEnv = {
  PI_WEB_PASSWORD: process.env.PI_WEB_PASSWORD,
  PI_WEB_OIDC_ISSUER: process.env.PI_WEB_OIDC_ISSUER,
  PI_WEB_OIDC_CLIENT_ID: process.env.PI_WEB_OIDC_CLIENT_ID,
  PI_WEB_OIDC_CLIENT_SECRET: process.env.PI_WEB_OIDC_CLIENT_SECRET,
  PI_WEB_OIDC_ALLOWED_GROUPS: process.env.PI_WEB_OIDC_ALLOWED_GROUPS,
  PI_WEB_SESSION_SECRET: process.env.PI_WEB_SESSION_SECRET,
};
const originalFetch = globalThis.fetch;

const issuer = "https://idp.example/application/o/pi-web/";
const discovery = {
  issuer,
  authorization_endpoint: "https://idp.example/application/o/authorize/",
  token_endpoint: "https://idp.example/application/o/token/",
  jwks_uri: "https://idp.example/application/o/pi-web/jwks/",
};
const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: "jwk" }), kid: "test-key", alg: "RS256", use: "sig" };

const jiti = createJiti(import.meta.url, {
  alias: { "@": process.cwd() },
  interopDefault: true,
  moduleCache: false,
});
const { GET: login } = await jiti.import("./login/route.ts");
const { GET: callback } = await jiti.import("./callback/route.ts");
const { resetOidcCache } = await jiti.import("../../../../lib/oidc.ts");
const { proxy } = await jiti.import("../../../../../proxy.ts");

function jsonResponse(body, status = 200) {
  return { ok: status >= 200 && status < 300, status, json: async () => body };
}

function encode(object) {
  return Buffer.from(JSON.stringify(object), "utf8").toString("base64url");
}

function signJwt(claims) {
  const input = `${encode({ alg: "RS256", kid: "test-key" })}.${encode(claims)}`;
  const signer = createSign("RSA-SHA256");
  signer.update(input);
  signer.end();
  return `${input}.${signer.sign(privateKey).toString("base64url")}`;
}

let tokenClaims;
const fetched = [];
let tokenStatus = 200;

function installIdpFetch() {
  globalThis.fetch = async (url, init) => {
    const target = String(url);
    fetched.push({ url: target, body: init?.body ? new URLSearchParams(String(init.body)) : undefined });
    if (target === `${issuer.replace(/\/$/, "")}/.well-known/openid-configuration`) {
      return jsonResponse(discovery);
    }
    if (target === discovery.jwks_uri) return jsonResponse({ keys: [jwk] });
    if (target === discovery.token_endpoint) {
      return tokenStatus === 200
        ? jsonResponse({ id_token: signJwt(tokenClaims) })
        : jsonResponse({ error: "invalid_grant" }, tokenStatus);
    }
    throw new Error(`unexpected fetch ${target}`);
  };
}

before(() => {
  delete process.env.PI_WEB_PASSWORD;
  delete process.env.PI_WEB_OIDC_ALLOWED_GROUPS;
  delete process.env.PI_WEB_SESSION_SECRET;
  process.env.PI_WEB_OIDC_ISSUER = issuer;
  process.env.PI_WEB_OIDC_CLIENT_ID = "pi-web";
  process.env.PI_WEB_OIDC_CLIENT_SECRET = "client-secret";
  installIdpFetch();
});
beforeEach(() => {
  resetOidcCache();
  fetched.length = 0;
  tokenStatus = 200;
  installIdpFetch();
});
after(() => {
  globalThis.fetch = originalFetch;
  for (const [key, value] of Object.entries(savedEnv)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});

function loginRequest(query = "") {
  return new NextRequest(`http://localhost/api/web-auth/oidc/login${query}`, {
    headers: { Host: "localhost" },
  });
}

function callbackRequest(query, cookie) {
  return new NextRequest(`http://localhost/api/web-auth/oidc/callback${query}`, {
    headers: { Host: "localhost", ...(cookie ? { Cookie: cookie } : {}) },
  });
}

function transactionFromCookie(response) {
  const cookie = response.cookies.get("pi_web_oidc_tx");
  const payload = cookie.value.split(".")[0];
  return JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
}

function claimsFor(nonce, overrides = {}) {
  const now = Math.floor(Date.now() / 1000);
  return {
    iss: issuer,
    aud: "pi-web",
    sub: "user-1",
    nonce,
    iat: now,
    exp: now + 300,
    preferred_username: "admin",
    groups: ["homelab-admins"],
    ...overrides,
  };
}

test("signs a user in through the provider and issues a Pi Web session", async () => {
  let response = await login(loginRequest("?next=%2Fsessions%3Fs%3D1"));
  assert.equal(response.status, 307);
  const authorize = new URL(response.headers.get("location"));
  assert.equal(`${authorize.origin}${authorize.pathname}`, discovery.authorization_endpoint);
  assert.equal(authorize.searchParams.get("client_id"), "pi-web");
  assert.equal(authorize.searchParams.get("redirect_uri"), "http://localhost/api/web-auth/oidc/callback");
  assert.equal(authorize.searchParams.get("code_challenge_method"), "S256");
  const txCookie = response.cookies.get("pi_web_oidc_tx");
  assert.equal(txCookie.httpOnly, true);
  assert.equal(txCookie.sameSite, "lax");
  assert.equal(txCookie.path, "/api/web-auth/oidc");
  assert.equal(txCookie.maxAge, 600);
  const transaction = transactionFromCookie(response);
  assert.equal(transaction.redirectUri, "http://localhost/api/web-auth/oidc/callback");
  assert.equal(transaction.next, "/sessions?s=1");

  tokenClaims = claimsFor(transaction.nonce);
  response = await callback(
    callbackRequest(
      `?code=the-code&state=${transaction.state}`,
      `pi_web_oidc_tx=${txCookie.value}`,
    ),
  );
  assert.equal(response.status, 307);
  assert.equal(response.headers.get("location"), "http://localhost/sessions?s=1");
  const session = response.cookies.get("pi_web_session");
  assert.match(session.value, /^v1\./);
  assert.equal(session.httpOnly, true);
  assert.equal(session.path, "/");
  assert.equal(response.cookies.get("pi_web_oidc_tx").maxAge, 0);

  const tokenRequest = fetched.find((entry) => entry.url === discovery.token_endpoint);
  assert.equal(tokenRequest.body.get("code"), "the-code");
  assert.equal(tokenRequest.body.get("code_verifier"), transaction.codeVerifier);
  assert.equal(tokenRequest.body.get("redirect_uri"), "http://localhost/api/web-auth/oidc/callback");
  assert.equal(tokenRequest.body.get("client_secret"), "client-secret");

  // The issued cookie is a working session for the proxy.
  const page = proxy(new NextRequest("http://localhost/", {
    headers: { Host: "localhost", Cookie: `pi_web_session=${session.value}` },
  }));
  assert.equal(page.status, 200);
});

test("rejects a callback whose state does not match the transaction", async () => {
  const response = await callback(callbackRequest("?code=the-code&state=wrong", "pi_web_oidc_tx=not-a-transaction"));
  assert.equal(response.status, 307);
  assert.equal(response.headers.get("location"), "http://localhost/login?error=oidc_failed");
  assert.equal(response.headers.get("set-cookie").includes("pi_web_session=v1."), false);
  assert.equal(fetched.some((entry) => entry.url === discovery.token_endpoint), false);
});

test("a provider error or failed token exchange lands on the login page", async () => {
  let response = await login(loginRequest());
  let transaction = transactionFromCookie(response);
  const txCookie = response.cookies.get("pi_web_oidc_tx").value;
  response = await callback(
    callbackRequest("?error=access_denied", `pi_web_oidc_tx=${txCookie}`),
  );
  assert.equal(response.headers.get("location"), "http://localhost/login?error=oidc_failed");

  tokenStatus = 400;
  response = await login(loginRequest());
  transaction = transactionFromCookie(response);
  response = await callback(
    callbackRequest(
      `?code=the-code&state=${transaction.state}`,
      `pi_web_oidc_tx=${response.cookies.get("pi_web_oidc_tx").value}`,
    ),
  );
  assert.equal(response.headers.get("location"), "http://localhost/login?error=oidc_failed");
  assert.equal(response.headers.get("set-cookie").includes("pi_web_session=v1."), false);
});

test("refuses an account outside PI_WEB_OIDC_ALLOWED_GROUPS", async () => {
  process.env.PI_WEB_OIDC_ALLOWED_GROUPS = "homelab-admins";
  try {
    const first = await login(loginRequest());
    const transaction = transactionFromCookie(first);
    tokenClaims = claimsFor(transaction.nonce, { groups: ["friends-and-family"] });
    const response = await callback(
      callbackRequest(
        `?code=the-code&state=${transaction.state}`,
        `pi_web_oidc_tx=${first.cookies.get("pi_web_oidc_tx").value}`,
      ),
    );
    assert.equal(response.headers.get("location"), "http://localhost/login?error=oidc_not_allowed");
    assert.equal(response.headers.get("set-cookie").includes("pi_web_session=v1."), false);
  } finally {
    delete process.env.PI_WEB_OIDC_ALLOWED_GROUPS;
  }
});

test("rejects an untrusted Host and is unavailable when OIDC is not configured", async () => {
  const untrusted = new NextRequest("http://evil.example/api/web-auth/oidc/login", {
    headers: { Host: "evil.example" },
  });
  assert.equal((await login(untrusted)).status, 403);
  const untrustedCallback = new NextRequest("http://evil.example/api/web-auth/oidc/callback?code=c&state=s", {
    headers: { Host: "evil.example" },
  });
  assert.equal((await callback(untrustedCallback)).status, 403);

  const saved = process.env.PI_WEB_OIDC_ISSUER;
  delete process.env.PI_WEB_OIDC_ISSUER;
  try {
    assert.equal((await login(loginRequest())).status, 404);
    assert.equal((await callback(callbackRequest("?code=c&state=s"))).status, 404);
  } finally {
    process.env.PI_WEB_OIDC_ISSUER = saved;
  }
});
