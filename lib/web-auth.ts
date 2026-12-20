import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";

export const PI_WEB_AUTH_USERNAME = "pi";
export const PI_WEB_SESSION_COOKIE = "pi_web_session";
export const PI_WEB_SESSION_MAX_AGE = 60 * 60 * 24 * 30;

export interface OidcSettings {
  issuer: string;
  clientId: string;
  clientSecret: string;
  scopes: string;
  redirectUri?: string;
  displayName: string;
  allowedGroups: string[];
}

function httpUrl(value: string | undefined): string | undefined {
  const trimmed = value?.trim();
  if (!trimmed) return undefined;
  try {
    const url = new URL(trimmed);
    if (url.protocol !== "https:" && url.protocol !== "http:") return undefined;
    return trimmed;
  } catch {
    return undefined;
  }
}

/**
 * The OpenID Connect provider configured for browser sign-in, or undefined when
 * any of the three required variables is missing. `PI_WEB_SESSION_SECRET` is
 * not part of it: the session cookie is signed either way.
 */
export function getOidcSettings(env: NodeJS.ProcessEnv = process.env): OidcSettings | undefined {
  const issuer = httpUrl(env.PI_WEB_OIDC_ISSUER);
  const clientId = env.PI_WEB_OIDC_CLIENT_ID?.trim();
  const clientSecret = env.PI_WEB_OIDC_CLIENT_SECRET;
  if (!issuer || !clientId || !clientSecret) return undefined;
  const redirectUri = httpUrl(env.PI_WEB_OIDC_REDIRECT_URI);
  const scopes = env.PI_WEB_OIDC_SCOPES?.trim() || "openid profile email";
  const displayName = env.PI_WEB_OIDC_DISPLAY_NAME?.trim() || "OpenID Connect";
  const allowedGroups = (env.PI_WEB_OIDC_ALLOWED_GROUPS ?? "")
    .split(/[\s,]+/)
    .map((group) => group.trim())
    .filter(Boolean);
  return { issuer, clientId, clientSecret, scopes, redirectUri, displayName, allowedGroups };
}

export function isOidcEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return getOidcSettings(env) !== undefined;
}

/**
 * The HMAC key of the session cookie: `PI_WEB_SESSION_SECRET` when set, else
 * the password, else the OIDC client secret. One key signs sessions whichever
 * way the user signed in, so a session survives a restart and a changed
 * password simply invalidates old sessions.
 */
export function webSessionSecret(env: NodeJS.ProcessEnv = process.env): string | undefined {
  const explicit = env.PI_WEB_SESSION_SECRET;
  if (explicit) return explicit;
  const password = env.PI_WEB_PASSWORD;
  if (isWebPasswordEnabled(password)) return password;
  return getOidcSettings(env)?.clientSecret;
}

/** Whether browser sign-in (password, OpenID Connect, or both) is enabled. */
export function isWebAuthEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return isWebPasswordEnabled(env.PI_WEB_PASSWORD) || isOidcEnabled(env);
}

export function isSecureRequest(request: Request): boolean {
  return new URL(request.url).protocol === "https:"
    || request.headers.get("x-forwarded-proto")?.split(",", 1)[0]?.trim() === "https";
}
function hashSecret(value: string): Buffer {
  return createHash("sha256").update(value, "utf8").digest();
}

function secretsEqual(actual: string, expected: string): boolean {
  return timingSafeEqual(hashSecret(actual), hashSecret(expected));
}

export function isWebPasswordEnabled(
  password: string | undefined = process.env.PI_WEB_PASSWORD,
): password is string {
  return typeof password === "string" && password.length > 0;
}

export function isValidWebPassword(
  suppliedPassword: string,
  password = process.env.PI_WEB_PASSWORD,
): boolean {
  return isWebPasswordEnabled(password) && secretsEqual(suppliedPassword, password);
}

export function isValidBasicAuthorization(
  authorization: string | null,
  password = process.env.PI_WEB_PASSWORD,
): boolean {
  if (!isWebPasswordEnabled(password) || !authorization) return false;

  const match = /^Basic\s+(\S+)$/i.exec(authorization);
  if (!match) return false;

  let credentials: string;
  try {
    const decoded = Buffer.from(match[1], "base64");
    if (decoded.toString("base64") !== match[1]) return false;
    credentials = new TextDecoder("utf-8", { fatal: true }).decode(decoded);
  } catch {
    return false;
  }

  const separator = credentials.indexOf(":");
  if (separator === -1) return false;

  const username = credentials.slice(0, separator);
  const suppliedPassword = credentials.slice(separator + 1);
  const usernameMatches = secretsEqual(username, PI_WEB_AUTH_USERNAME);
  const passwordMatches = isValidWebPassword(suppliedPassword, password);
  return usernameMatches && passwordMatches;
}

function sessionSignature(payload: string, secret: string): string {
  return createHmac("sha256", secret).update(`pi-web-session:${payload}`, "utf8").digest("hex");
}

export function createWebSessionToken(
  secret: string,
  now = Date.now(),
  nonce = randomBytes(16).toString("hex"),
): string {
  const payload = `v1.${Math.floor(now / 1000) + PI_WEB_SESSION_MAX_AGE}.${nonce}`;
  return `${payload}.${sessionSignature(payload, secret)}`;
}

export function isValidWebSessionToken(
  token: string | undefined,
  secret = webSessionSecret(),
  now = Date.now(),
): boolean {
  if (!token || !secret) return false;

  const match = /^(v1\.(\d+)\.[a-f0-9]{32})\.([a-f0-9]{64})$/.exec(token);
  if (!match) return false;

  const expiresAt = Number(match[2]);
  if (!Number.isSafeInteger(expiresAt) || expiresAt <= Math.floor(now / 1000)) return false;
  return secretsEqual(match[3], sessionSignature(match[1], secret));
}
