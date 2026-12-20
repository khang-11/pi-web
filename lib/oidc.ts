import {
  constants as cryptoConstants,
  createHash,
  createHmac,
  createPublicKey,
  randomBytes,
  timingSafeEqual,
  verify as verifySignature,
} from "node:crypto";
import { safeLoginPath } from "./login-destination";
import type { OidcSettings } from "./web-auth";

// OpenID Connect sign-in: authorization code flow with PKCE, the client secret
// sent at the token endpoint, and the ID token verified against the provider's
// JWKS. No dependency: discovery, the token request and RS/PS/ES signatures all
// fit in node:crypto and fetch.

export const OIDC_TX_COOKIE = "pi_web_oidc_tx";
export const OIDC_TX_MAX_AGE_SECONDS = 600;
export const OIDC_CALLBACK_PATH = "/api/web-auth/oidc/callback";

const HTTP_TIMEOUT_MS = 10_000;
const CLOCK_SKEW_SECONDS = 60;
const DISCOVERY_CACHE_MS = 5 * 60_000;
const JWKS_CACHE_MS = 5 * 60_000;

export type OidcFetch = typeof fetch;

export class OidcError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OidcError";
  }
}

export interface OidcDiscovery {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
}

export interface OidcTransaction {
  state: string;
  nonce: string;
  codeVerifier: string;
  redirectUri: string;
  next: string;
  expiresAt: number;
}

export interface OidcClaims {
  sub: string;
  email?: string;
  name?: string;
  preferred_username?: string;
  groups?: string[];
  [claim: string]: unknown;
}

interface JsonWebKeySet {
  keys: Record<string, unknown>[];
}

interface CacheEntry<T> {
  value: T;
  expiresAt: number;
}

interface OidcCache {
  discovery: Map<string, CacheEntry<OidcDiscovery>>;
  jwks: Map<string, CacheEntry<JsonWebKeySet>>;
}

const CACHE_SYMBOL = Symbol.for("pi-web:oidc-cache");

function cache(): OidcCache {
  const holder = globalThis as Record<symbol, unknown>;
  const existing = holder[CACHE_SYMBOL] as OidcCache | undefined;
  if (existing) return existing;
  const created: OidcCache = { discovery: new Map(), jwks: new Map() };
  holder[CACHE_SYMBOL] = created;
  return created;
}

/** Forget cached discovery documents and keys (tests, key rotation retries). */
export function resetOidcCache(): void {
  const holder = globalThis as Record<symbol, unknown>;
  delete holder[CACHE_SYMBOL];
}

function httpUrl(value: unknown): string | undefined {
  if (typeof value !== "string" || !value) return undefined;
  try {
    const url = new URL(value);
    if (url.protocol !== "https:" && url.protocol !== "http:") return undefined;
    return url.href;
  } catch {
    return undefined;
  }
}

function issuerKey(value: string): string {
  return value.replace(/\/+$/, "");
}

async function fetchJson(url: string, init: RequestInit, fetchImpl: OidcFetch): Promise<unknown> {
  const response = await fetchImpl(url, {
    ...init,
    signal: AbortSignal.timeout(HTTP_TIMEOUT_MS),
  });
  if (!response.ok) {
    throw new OidcError(`${new URL(url).origin}${new URL(url).pathname} answered ${response.status}`);
  }
  try {
    return await response.json();
  } catch {
    throw new OidcError(`${new URL(url).origin}${new URL(url).pathname} answered invalid JSON`);
  }
}

export async function getOidcDiscovery(
  settings: OidcSettings,
  fetchImpl: OidcFetch = fetch,
): Promise<OidcDiscovery> {
  const key = issuerKey(settings.issuer);
  const cached = cache().discovery.get(key);
  const now = Date.now();
  if (cached && cached.expiresAt > now) return cached.value;

  const url = `${key}/.well-known/openid-configuration`;
  const document = await fetchJson(url, { headers: { Accept: "application/json" } }, fetchImpl);
  if (typeof document !== "object" || document === null) {
    throw new OidcError("OIDC discovery document is not an object");
  }
  const record = document as Record<string, unknown>;
  const discoveredIssuer = typeof record.issuer === "string" ? record.issuer : undefined;
  if (!discoveredIssuer || issuerKey(discoveredIssuer) !== key) {
    throw new OidcError("OIDC discovery issuer does not match PI_WEB_OIDC_ISSUER");
  }
  const authorizationEndpoint = httpUrl(record.authorization_endpoint);
  const tokenEndpoint = httpUrl(record.token_endpoint);
  const jwksUri = httpUrl(record.jwks_uri);
  if (!authorizationEndpoint || !tokenEndpoint || !jwksUri) {
    throw new OidcError("OIDC discovery document is missing endpoints");
  }

  const discovery: OidcDiscovery = {
    issuer: discoveredIssuer,
    authorization_endpoint: authorizationEndpoint,
    token_endpoint: tokenEndpoint,
    jwks_uri: jwksUri,
  };
  cache().discovery.set(key, { value: discovery, expiresAt: now + DISCOVERY_CACHE_MS });
  return discovery;
}

async function getJwks(
  jwksUri: string,
  fetchImpl: OidcFetch,
  forceRefresh: boolean,
): Promise<JsonWebKeySet> {
  const now = Date.now();
  const cached = cache().jwks.get(jwksUri);
  if (!forceRefresh && cached && cached.expiresAt > now) return cached.value;

  const document = await fetchJson(jwksUri, { headers: { Accept: "application/json" } }, fetchImpl);
  const keys = typeof document === "object" && document !== null
    ? (document as Record<string, unknown>).keys
    : undefined;
  if (!Array.isArray(keys)) throw new OidcError("OIDC JWKS response has no keys");
  const jwks: JsonWebKeySet = {
    keys: keys.filter((entry): entry is Record<string, unknown> =>
      typeof entry === "object" && entry !== null),
  };
  cache().jwks.set(jwksUri, { value: jwks, expiresAt: now + JWKS_CACHE_MS });
  return jwks;
}

function base64url(buffer: Buffer): string {
  return buffer.toString("base64url");
}

export function pkceChallenge(codeVerifier: string): string {
  return base64url(createHash("sha256").update(codeVerifier, "utf8").digest());
}

function transactionSignature(payload: string, secret: string): string {
  return createHmac("sha256", secret).update(`pi-web-oidc-tx:${payload}`, "utf8").digest("base64url");
}

export function sealOidcTransaction(transaction: OidcTransaction, secret: string): string {
  const payload = Buffer.from(JSON.stringify(transaction), "utf8").toString("base64url");
  return `${payload}.${transactionSignature(payload, secret)}`;
}

export function unsealOidcTransaction(
  value: string | undefined,
  secret: string | undefined,
  now = Date.now(),
): OidcTransaction | undefined {
  if (!value || !secret) return undefined;
  const separator = value.lastIndexOf(".");
  if (separator <= 0) return undefined;
  const payload = value.slice(0, separator);
  const supplied = value.slice(separator + 1);
  const expected = transactionSignature(payload, secret);
  const suppliedBytes = Buffer.from(supplied, "utf8");
  const expectedBytes = Buffer.from(expected, "utf8");
  if (suppliedBytes.length !== expectedBytes.length || !timingSafeEqual(suppliedBytes, expectedBytes)) {
    return undefined;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
  } catch {
    return undefined;
  }
  if (typeof parsed !== "object" || parsed === null) return undefined;
  const record = parsed as Record<string, unknown>;
  const fields = ["state", "nonce", "codeVerifier", "redirectUri", "next"] as const;
  if (fields.some((field) => typeof record[field] !== "string")) return undefined;
  if (typeof record.expiresAt !== "number" || !Number.isFinite(record.expiresAt)) return undefined;
  if (record.expiresAt <= Math.floor(now / 1000)) return undefined;
  const redirectUri = httpUrl(record.redirectUri);
  if (!redirectUri) return undefined;
  return {
    state: record.state as string,
    nonce: record.nonce as string,
    codeVerifier: record.codeVerifier as string,
    redirectUri,
    next: safeLoginPath(record.next as string),
    expiresAt: record.expiresAt,
  };
}

/**
 * The origin the browser used, from the forwarded headers a reverse proxy sets
 * (Cloudflare Tunnel, `tailscale serve`, nginx). Only for building redirects:
 * the Host check has already run.
 */
export function publicOrigin(request: Request): string {
  const url = new URL(request.url);
  const forwardedProto = request.headers.get("x-forwarded-proto")?.split(",", 1)[0]?.trim();
  const forwardedHost = request.headers.get("x-forwarded-host")?.split(",", 1)[0]?.trim();
  const protocol = forwardedProto === "https" || forwardedProto === "http"
    ? `${forwardedProto}:`
    : url.protocol;
  const host = forwardedHost || request.headers.get("host") || url.host;
  return new URL(`${protocol}//${host}`).origin;
}

/** The callback URI registered with the provider: the configured one, or this origin's. */
export function oidcRedirectUri(settings: OidcSettings, request: Request): string {
  if (settings.redirectUri) return settings.redirectUri;
  return new URL(OIDC_CALLBACK_PATH, publicOrigin(request)).href;
}

export async function createOidcLogin(
  settings: OidcSettings,
  options: {
    redirectUri: string;
    next: string | null;
    now?: number;
    fetchImpl?: OidcFetch;
  },
): Promise<{ url: string; transaction: OidcTransaction }> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const now = options.now ?? Date.now();
  const discovery = await getOidcDiscovery(settings, fetchImpl);

  const state = randomBytes(24).toString("hex");
  const nonce = randomBytes(24).toString("hex");
  const codeVerifier = base64url(randomBytes(32));
  const transaction: OidcTransaction = {
    state,
    nonce,
    codeVerifier,
    redirectUri: options.redirectUri,
    next: safeLoginPath(options.next),
    expiresAt: Math.floor(now / 1000) + OIDC_TX_MAX_AGE_SECONDS,
  };

  const url = new URL(discovery.authorization_endpoint);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", settings.clientId);
  url.searchParams.set("redirect_uri", options.redirectUri);
  url.searchParams.set("scope", settings.scopes);
  url.searchParams.set("state", state);
  url.searchParams.set("nonce", nonce);
  url.searchParams.set("code_challenge", pkceChallenge(codeVerifier));
  url.searchParams.set("code_challenge_method", "S256");
  return { url: url.toString(), transaction };
}

export async function exchangeOidcCode(
  settings: OidcSettings,
  discovery: OidcDiscovery,
  params: { code: string; redirectUri: string; codeVerifier: string },
  fetchImpl: OidcFetch = fetch,
): Promise<string> {
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code: params.code,
    redirect_uri: params.redirectUri,
    client_id: settings.clientId,
    client_secret: settings.clientSecret,
    code_verifier: params.codeVerifier,
  });
  const document = await fetchJson(
    discovery.token_endpoint,
    {
      method: "POST",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body,
    },
    fetchImpl,
  );
  const idToken = typeof document === "object" && document !== null
    ? (document as Record<string, unknown>).id_token
    : undefined;
  if (typeof idToken !== "string" || !idToken) {
    throw new OidcError("OIDC token response has no id_token");
  }
  return idToken;
}

type AlgorithmSpec = {
  digest: "sha256" | "sha384" | "sha512";
  kty: "RSA" | "EC";
  mode: "rsa" | "pss" | "ecdsa";
};

const ALGORITHMS: Record<string, AlgorithmSpec> = {
  RS256: { digest: "sha256", kty: "RSA", mode: "rsa" },
  RS384: { digest: "sha384", kty: "RSA", mode: "rsa" },
  RS512: { digest: "sha512", kty: "RSA", mode: "rsa" },
  PS256: { digest: "sha256", kty: "RSA", mode: "pss" },
  PS384: { digest: "sha384", kty: "RSA", mode: "pss" },
  PS512: { digest: "sha512", kty: "RSA", mode: "pss" },
  ES256: { digest: "sha256", kty: "EC", mode: "ecdsa" },
  ES384: { digest: "sha384", kty: "EC", mode: "ecdsa" },
  ES512: { digest: "sha512", kty: "EC", mode: "ecdsa" },
};

function verifyJwtSignature(
  jwk: Record<string, unknown>,
  algorithm: string,
  signingInput: string,
  signature: Buffer,
): boolean {
  const spec = ALGORITHMS[algorithm];
  if (!spec) return false;
  if (typeof jwk.alg === "string" && jwk.alg !== algorithm) return false;
  if (jwk.kty !== spec.kty) return false;

  let key;
  try {
    key = createPublicKey({ key: jwk as JsonWebKey, format: "jwk" });
  } catch {
    return false;
  }
  try {
    const data = Buffer.from(signingInput, "utf8");
    if (spec.mode === "ecdsa") {
      return verifySignature(spec.digest, data, { key, dsaEncoding: "ieee-p1363" }, signature);
    }
    if (spec.mode === "pss") {
      return verifySignature(
        spec.digest,
        data,
        { key, padding: cryptoConstants.RSA_PKCS1_PSS_PADDING, saltLength: cryptoConstants.RSA_PSS_SALTLEN_DIGEST },
        signature,
      );
    }
    return verifySignature(spec.digest, data, { key }, signature);
  } catch {
    return false;
  }
}

function decodeJsonPart(part: string, name: string): Record<string, unknown> {
  try {
    const parsed: unknown = JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      throw new Error("not an object");
    }
    return parsed as Record<string, unknown>;
  } catch {
    throw new OidcError(`OIDC ${name} is not valid JSON`);
  }
}

export async function verifyIdToken(
  settings: OidcSettings,
  discovery: OidcDiscovery,
  idToken: string,
  options: { nonce: string; now?: number; fetchImpl?: OidcFetch },
): Promise<OidcClaims> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const now = Math.floor((options.now ?? Date.now()) / 1000);

  const parts = idToken.split(".");
  if (parts.length !== 3) throw new OidcError("OIDC id_token is not a JWT");
  const [headerPart, payloadPart, signaturePart] = parts;
  const header = decodeJsonPart(headerPart, "id_token header");
  const payload = decodeJsonPart(payloadPart, "id_token payload");
  const algorithm = typeof header.alg === "string" ? header.alg : "";
  const spec = ALGORITHMS[algorithm];
  if (!spec) throw new OidcError(`OIDC id_token uses unsupported algorithm ${algorithm || "(none)"}`);
  const kid = typeof header.kid === "string" ? header.kid : undefined;
  const signature = Buffer.from(signaturePart, "base64url");
  const signingInput = `${headerPart}.${payloadPart}`;

  const tryKeys = (jwks: JsonWebKeySet): boolean => {
    const candidates = jwks.keys.filter((key) =>
      (kid === undefined || key.kid === kid) && key.kty === spec.kty);
    return candidates.some((key) => verifyJwtSignature(key, algorithm, signingInput, signature));
  };

  let verified = tryKeys(await getJwks(discovery.jwks_uri, fetchImpl, false));
  if (!verified) {
    // The provider may have rotated its keys since the last fetch (or the
    // cache started empty); one refresh covers both.
    verified = tryKeys(await getJwks(discovery.jwks_uri, fetchImpl, true));
  }
  if (!verified) throw new OidcError("OIDC id_token signature is not valid");

  if (typeof payload.iss !== "string" || issuerKey(payload.iss) !== issuerKey(settings.issuer)) {
    throw new OidcError("OIDC id_token issuer does not match PI_WEB_OIDC_ISSUER");
  }
  const audiences = typeof payload.aud === "string"
    ? [payload.aud]
    : Array.isArray(payload.aud)
      ? payload.aud.filter((value): value is string => typeof value === "string")
      : [];
  if (!audiences.includes(settings.clientId)) {
    throw new OidcError("OIDC id_token audience does not include the client id");
  }
  if (typeof payload.azp === "string" && payload.azp !== settings.clientId) {
    throw new OidcError("OIDC id_token authorized party does not match the client id");
  }
  if (typeof payload.exp !== "number" || payload.exp <= now - CLOCK_SKEW_SECONDS) {
    throw new OidcError("OIDC id_token is expired");
  }
  if (typeof payload.nbf === "number" && payload.nbf > now + CLOCK_SKEW_SECONDS) {
    throw new OidcError("OIDC id_token is not valid yet");
  }
  if (typeof payload.nonce !== "string" || payload.nonce !== options.nonce) {
    throw new OidcError("OIDC id_token nonce does not match the sign-in request");
  }
  if (typeof payload.sub !== "string" || !payload.sub) {
    throw new OidcError("OIDC id_token has no subject");
  }

  return payload as OidcClaims;
}

/** Whether the signed-in claims may use Pi Web (`PI_WEB_OIDC_ALLOWED_GROUPS`). */
export function isOidcAccessAllowed(settings: OidcSettings, claims: OidcClaims): boolean {
  if (settings.allowedGroups.length === 0) return true;
  const groups = Array.isArray(claims.groups)
    ? claims.groups.filter((group): group is string => typeof group === "string")
    : [];
  return groups.some((group) => settings.allowedGroups.includes(group));
}
