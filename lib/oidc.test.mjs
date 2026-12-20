import assert from "node:assert/strict";
import { createSign, generateKeyPairSync } from "node:crypto";
import test from "node:test";
import { createJiti } from "jiti";

const jiti = createJiti(import.meta.url, { alias: { "@": process.cwd() }, interopDefault: true });
const {
  createOidcLogin,
  exchangeOidcCode,
  isOidcAccessAllowed,
  oidcRedirectUri,
  pkceChallenge,
  publicOrigin,
  resetOidcCache,
  sealOidcTransaction,
  unsealOidcTransaction,
  verifyIdToken,
} = await jiti.import("./oidc.ts");

const settings = {
  issuer: "https://idp.example/application/o/pi-web/",
  clientId: "pi-web",
  clientSecret: "client-secret",
  scopes: "openid profile email",
  displayName: "Authentik",
  allowedGroups: [],
};

const discovery = {
  issuer: settings.issuer,
  authorization_endpoint: "https://idp.example/application/o/authorize/",
  token_endpoint: "https://idp.example/application/o/token/",
  jwks_uri: "https://idp.example/application/o/pi-web/jwks/",
};

const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = { ...publicKey.export({ format: "jwk" }), kid: "key-1", alg: "RS256", use: "sig" };

function jsonResponse(body, status = 200) {
  return { ok: status >= 200 && status < 300, status, json: async () => body };
}

function encode(object) {
  return Buffer.from(JSON.stringify(object), "utf8").toString("base64url");
}

function signJwt(claims, header = { alg: "RS256", kid: "key-1" }, key = privateKey) {
  const input = `${encode(header)}.${encode(claims)}`;
  const signer = createSign("RSA-SHA256");
  signer.update(input);
  signer.end();
  return `${input}.${signer.sign(key).toString("base64url")}`;
}

function jwksFetch(keys = [jwk]) {
  const calls = [];
  const fetchImpl = async (url) => {
    calls.push(String(url));
    return jsonResponse({ keys });
  };
  return { fetchImpl, calls };
}

function baseClaims(overrides = {}) {
  const now = Math.floor(Date.now() / 1000);
  return {
    iss: settings.issuer,
    aud: settings.clientId,
    sub: "user-1",
    nonce: "nonce-1",
    iat: now,
    exp: now + 300,
    preferred_username: "admin",
    email: "admin@example.com",
    groups: ["homelab-admins"],
    ...overrides,
  };
}

test("verifies a signed ID token and returns its claims", async () => {
  const { fetchImpl } = jwksFetch();
  const subjectSettings = { ...settings };
  const token = signJwt(baseClaims());
  const claims = await verifyIdToken(subjectSettings, discovery, token, {
    nonce: "nonce-1",
    fetchImpl,
  });
  assert.equal(claims.sub, "user-1");
  assert.equal(claims.preferred_username, "admin");
  assert.deepEqual(claims.groups, ["homelab-admins"]);
});

test("rejects a wrong nonce, audience, issuer, expiry or signature", async () => {
  const { fetchImpl } = jwksFetch();
  const cases = [
    ["nonce", { nonce: "other" }],
    ["aud", { aud: "someone-else" }],
    ["iss", { iss: "https://evil.example/" }],
    ["exp", { exp: Math.floor(Date.now() / 1000) - 3600 }],
  ];
  for (const [label, claims] of cases) {
    await assert.rejects(
      verifyIdToken(settings, discovery, signJwt(baseClaims(claims)), { nonce: "nonce-1", fetchImpl }),
      /OIDC id_token/,
      label,
    );
  }
  const valid = signJwt(baseClaims());
  const tampered = `${valid.slice(0, -4)}AAAA`;
  await assert.rejects(
    verifyIdToken(settings, discovery, tampered, { nonce: "nonce-1", fetchImpl }),
    /signature is not valid/,
  );
  const { privateKey: otherKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  await assert.rejects(
    verifyIdToken(settings, discovery, signJwt(baseClaims(), { alg: "RS256", kid: "key-1" }, otherKey), {
      nonce: "nonce-1",
      fetchImpl,
    }),
    /signature is not valid/,
  );
});

test("refuses an unsigned or unsupported-algorithm ID token", async () => {
  const { fetchImpl } = jwksFetch();
  const unsigned = `${encode({ alg: "none" })}.${encode(baseClaims())}.`;
  await assert.rejects(
    verifyIdToken(settings, discovery, unsigned, { nonce: "nonce-1", fetchImpl }),
    /unsupported algorithm/,
  );
});

test("refetches the JWKS once when the cached keys do not verify the token", async () => {
  resetOidcCache();
  let calls = 0;
  const fetchImpl = async () => {
    calls++;
    return jsonResponse({ keys: calls === 1 ? [] : [jwk] });
  };
  const claims = await verifyIdToken(settings, discovery, signJwt(baseClaims()), {
    nonce: "nonce-1",
    fetchImpl,
  });
  assert.equal(claims.sub, "user-1");
  assert.equal(calls, 2);
  resetOidcCache();
});

test("checks the groups claim when allowed groups are configured", () => {
  const restricted = { ...settings, allowedGroups: ["homelab-admins"] };
  assert.equal(isOidcAccessAllowed(restricted, { sub: "u", groups: ["homelab-admins"] }), true);
  assert.equal(isOidcAccessAllowed(restricted, { sub: "u", groups: ["friends-and-family"] }), false);
  assert.equal(isOidcAccessAllowed(restricted, { sub: "u", groups: "homelab-admins" }), false);
  assert.equal(isOidcAccessAllowed(settings, { sub: "u" }), true);
});

test("builds an authorization URL with state, nonce and a PKCE S256 challenge", async () => {
  resetOidcCache();
  const fetchImpl = async () => jsonResponse(discovery);
  const { url, transaction } = await createOidcLogin(settings, {
    redirectUri: "https://pi.example/api/web-auth/oidc/callback",
    next: "/sessions?s=1",
    fetchImpl,
    now: 1_700_000_000_000,
  });
  const parsed = new URL(url);
  assert.equal(`${parsed.origin}${parsed.pathname}`, discovery.authorization_endpoint);
  assert.equal(parsed.searchParams.get("response_type"), "code");
  assert.equal(parsed.searchParams.get("client_id"), "pi-web");
  assert.equal(parsed.searchParams.get("redirect_uri"), "https://pi.example/api/web-auth/oidc/callback");
  assert.equal(parsed.searchParams.get("scope"), "openid profile email");
  assert.equal(parsed.searchParams.get("code_challenge_method"), "S256");
  assert.equal(parsed.searchParams.get("code_challenge"), pkceChallenge(transaction.codeVerifier));
  assert.equal(parsed.searchParams.get("state"), transaction.state);
  assert.equal(parsed.searchParams.get("nonce"), transaction.nonce);
  assert.equal(transaction.next, "/sessions?s=1");
  assert.equal(transaction.expiresAt, 1_700_000_000 + 600);
  resetOidcCache();
});

test("seals the sign-in transaction and rejects tampered, expired or foreign cookies", () => {
  const transaction = {
    state: "state",
    nonce: "nonce",
    codeVerifier: "verifier",
    redirectUri: "https://pi.example/api/web-auth/oidc/callback",
    next: "//evil.example/",
    expiresAt: 1_700_000_600,
  };
  const sealed = sealOidcTransaction(transaction, "secret");
  const opened = unsealOidcTransaction(sealed, "secret", 1_700_000_000_000);
  assert.equal(opened.state, "state");
  assert.equal(opened.next, "/");
  assert.equal(unsealOidcTransaction(sealed, "other", 1_700_000_000_000), undefined);
  assert.equal(unsealOidcTransaction(`${sealed}x`, "secret", 1_700_000_000_000), undefined);
  assert.equal(unsealOidcTransaction(sealed, "secret", 1_700_000_700_000), undefined);
  assert.equal(unsealOidcTransaction(undefined, "secret"), undefined);
});

test("exchanges the authorization code at the token endpoint with PKCE and the client secret", async () => {
  let captured;
  const fetchImpl = async (url, init) => {
    captured = { url: String(url), init };
    return jsonResponse({ id_token: "signed-token" });
  };
  const idToken = await exchangeOidcCode(
    settings,
    discovery,
    {
      code: "the-code",
      redirectUri: "https://pi.example/api/web-auth/oidc/callback",
      codeVerifier: "the-verifier",
    },
    fetchImpl,
  );
  assert.equal(idToken, "signed-token");
  assert.equal(captured.url, discovery.token_endpoint);
  assert.equal(captured.init.method, "POST");
  const body = new URLSearchParams(String(captured.init.body));
  assert.equal(body.get("grant_type"), "authorization_code");
  assert.equal(body.get("code"), "the-code");
  assert.equal(body.get("redirect_uri"), "https://pi.example/api/web-auth/oidc/callback");
  assert.equal(body.get("client_id"), "pi-web");
  assert.equal(body.get("client_secret"), "client-secret");
  assert.equal(body.get("code_verifier"), "the-verifier");

  await assert.rejects(
    exchangeOidcCode(settings, discovery, { code: "c", redirectUri: "https://x", codeVerifier: "v" }, async () => jsonResponse({}, 401)),
    /answered 401/,
  );
  await assert.rejects(
    exchangeOidcCode(settings, discovery, { code: "c", redirectUri: "https://x", codeVerifier: "v" }, async () => jsonResponse({})),
    /no id_token/,
  );
});

test("derives the redirect URI and public origin from the request", () => {
  const request = new Request("http://100.115.14.31:30141/api/web-auth/oidc/login", {
    headers: { Host: "100.115.14.31:30141" },
  });
  assert.equal(publicOrigin(request), "http://100.115.14.31:30141");
  assert.equal(oidcRedirectUri(settings, request), "http://100.115.14.31:30141/api/web-auth/oidc/callback");
  assert.equal(
    oidcRedirectUri({ ...settings, redirectUri: "https://pi.khangg.com/api/web-auth/oidc/callback" }, request),
    "https://pi.khangg.com/api/web-auth/oidc/callback",
  );

  const proxied = new Request("http://gateway.internal:8080/api/web-auth/oidc/login", {
    headers: {
      Host: "gateway.internal:8080",
      "x-forwarded-host": "pi.khangg.com",
      "x-forwarded-proto": "https, http",
    },
  });
  assert.equal(publicOrigin(proxied), "https://pi.khangg.com");
});
