import assert from "node:assert/strict";
import test from "node:test";

async function loadSubject() {
  return import("./web-auth.ts");
}

function authorization(username, password) {
  return `Basic ${Buffer.from(`${username}:${password}`, "utf8").toString("base64")}`;
}

test("enables password authentication only for a non-empty configured password", async () => {
  const { isWebPasswordEnabled } = await loadSubject();
  assert.equal(isWebPasswordEnabled(undefined), false);
  assert.equal(isWebPasswordEnabled(""), false);
  assert.equal(isWebPasswordEnabled("secret"), true);
});

test("accepts only the fixed pi username and configured password", async () => {
  const { isValidBasicAuthorization } = await loadSubject();
  assert.equal(isValidBasicAuthorization(authorization("pi", "secret"), "secret"), true);
  assert.equal(isValidBasicAuthorization(authorization("admin", "secret"), "secret"), false);
  assert.equal(isValidBasicAuthorization(authorization("pi", "wrong"), "secret"), false);
});

test("supports UTF-8 passwords and colons in the password", async () => {
  const { isValidBasicAuthorization } = await loadSubject();
  const password = "口令:with:colons";
  assert.equal(isValidBasicAuthorization(authorization("pi", password), password), true);
});

test("rejects missing, malformed, and non-canonical authorization values", async () => {
  const { isValidBasicAuthorization } = await loadSubject();
  const valid = authorization("pi", "secret");

  assert.equal(isValidBasicAuthorization(null, "secret"), false);
  assert.equal(isValidBasicAuthorization("Bearer token", "secret"), false);
  assert.equal(isValidBasicAuthorization("Basic !!!", "secret"), false);
  assert.equal(isValidBasicAuthorization(`${valid}!`, "secret"), false);
  assert.equal(isValidBasicAuthorization(
    `Basic ${Buffer.from("missing-separator", "utf8").toString("base64")}`,
    "secret",
  ), false);
});

test("does not authenticate when password protection is disabled", async () => {
  const { isValidBasicAuthorization } = await loadSubject();
  assert.equal(isValidBasicAuthorization(authorization("pi", ""), ""), false);
  assert.equal(isValidBasicAuthorization(authorization("pi", "secret"), undefined), false);
});

test("creates signed sessions that expire and cannot be altered", async () => {
  const {
    createWebSessionToken,
    isValidWebSessionToken,
    PI_WEB_SESSION_MAX_AGE,
  } = await loadSubject();
  const now = Date.UTC(2026, 8, 7);
  const token = createWebSessionToken("secret", now, "a".repeat(32));

  assert.equal(isValidWebSessionToken(token, "secret", now), true);
  assert.equal(isValidWebSessionToken(token, "wrong", now), false);
  assert.equal(isValidWebSessionToken(`${token.slice(0, -1)}0`, "secret", now), false);
  assert.equal(isValidWebSessionToken(token, "secret", now + PI_WEB_SESSION_MAX_AGE * 1000), false);
});

test("enables OIDC only when issuer, client id and secret are all set", async () => {
  const { getOidcSettings, isOidcEnabled } = await loadSubject();
  const env = {
    PI_WEB_OIDC_ISSUER: "https://auth.example/application/o/pi-web/",
    PI_WEB_OIDC_CLIENT_ID: "pi-web",
    PI_WEB_OIDC_CLIENT_SECRET: "client-secret",
    PI_WEB_OIDC_SCOPES: "openid profile",
    PI_WEB_OIDC_DISPLAY_NAME: "Authentik",
    PI_WEB_OIDC_ALLOWED_GROUPS: "homelab-admins, ops",
    PI_WEB_OIDC_REDIRECT_URI: "https://pi.example/api/web-auth/oidc/callback",
  };
  const settings = getOidcSettings(env);
  assert.equal(settings.issuer, env.PI_WEB_OIDC_ISSUER);
  assert.equal(settings.clientId, "pi-web");
  assert.equal(settings.clientSecret, "client-secret");
  assert.equal(settings.scopes, "openid profile");
  assert.equal(settings.displayName, "Authentik");
  assert.deepEqual(settings.allowedGroups, ["homelab-admins", "ops"]);
  assert.equal(settings.redirectUri, env.PI_WEB_OIDC_REDIRECT_URI);
  assert.equal(isOidcEnabled(env), true);

  assert.equal(isOidcEnabled({ ...env, PI_WEB_OIDC_CLIENT_SECRET: "" }), false);
  assert.equal(isOidcEnabled({ ...env, PI_WEB_OIDC_ISSUER: "ftp://bad" }), false);
  assert.equal(isOidcEnabled({}), false);
  const defaults = getOidcSettings({ ...env, PI_WEB_OIDC_SCOPES: "", PI_WEB_OIDC_DISPLAY_NAME: "", PI_WEB_OIDC_REDIRECT_URI: "" });
  assert.equal(defaults.scopes, "openid profile email");
  assert.equal(defaults.displayName, "OpenID Connect");
  assert.equal(defaults.redirectUri, undefined);
});

test("signs sessions with the session secret, else the password, else the OIDC client secret", async () => {
  const { webSessionSecret, isWebAuthEnabled } = await loadSubject();
  const oidc = {
    PI_WEB_OIDC_ISSUER: "https://auth.example/application/o/pi-web/",
    PI_WEB_OIDC_CLIENT_ID: "pi-web",
    PI_WEB_OIDC_CLIENT_SECRET: "client-secret",
  };
  assert.equal(webSessionSecret({ ...oidc, PI_WEB_PASSWORD: "pw" }), "pw");
  assert.equal(webSessionSecret(oidc), "client-secret");
  assert.equal(webSessionSecret({ ...oidc, PI_WEB_PASSWORD: "pw", PI_WEB_SESSION_SECRET: "session-secret" }), "session-secret");
  assert.equal(webSessionSecret({}), undefined);
  assert.equal(isWebAuthEnabled({}), false);
  assert.equal(isWebAuthEnabled({ PI_WEB_PASSWORD: "pw" }), true);
  assert.equal(isWebAuthEnabled(oidc), true);
});

test("accepts a session token without a password when given the signing secret", async () => {
  const { createWebSessionToken, isValidWebSessionToken } = await loadSubject();
  const original = { password: process.env.PI_WEB_PASSWORD, oidc: process.env.PI_WEB_OIDC_ISSUER };
  delete process.env.PI_WEB_PASSWORD;
  delete process.env.PI_WEB_OIDC_ISSUER;
  try {
    const token = createWebSessionToken("client-secret");
    assert.equal(isValidWebSessionToken(token, "client-secret"), true);
    assert.equal(isValidWebSessionToken(token, "other"), false);
    assert.equal(isValidWebSessionToken(token), false);
  } finally {
    if (original.password !== undefined) process.env.PI_WEB_PASSWORD = original.password;
    if (original.oidc !== undefined) process.env.PI_WEB_OIDC_ISSUER = original.oidc;
  }
});
