import { NextRequest, NextResponse } from "next/server";
import { isApiRequestHostAllowed } from "@/lib/request-security";
import {
  exchangeOidcCode,
  getOidcDiscovery,
  isOidcAccessAllowed,
  OIDC_TX_COOKIE,
  publicOrigin,
  unsealOidcTransaction,
  verifyIdToken,
} from "@/lib/oidc";
import {
  createWebSessionToken,
  getOidcSettings,
  isSecureRequest,
  PI_WEB_SESSION_COOKIE,
  PI_WEB_SESSION_MAX_AGE,
  webSessionSecret,
} from "@/lib/web-auth";

export const dynamic = "force-dynamic";

function clearTransactionCookie(response: NextResponse, request: Request): void {
  response.cookies.set({
    name: OIDC_TX_COOKIE,
    value: "",
    httpOnly: true,
    sameSite: "lax",
    secure: isSecureRequest(request),
    path: "/api/web-auth/oidc",
    maxAge: 0,
  });
}

function loginFailure(request: NextRequest, code: string, reason: string): NextResponse {
  console.warn(`[web-auth] OIDC sign-in failed: ${reason}`);
  const response = NextResponse.redirect(new URL(`/login?error=${code}`, publicOrigin(request)));
  clearTransactionCookie(response, request);
  return response;
}

// The provider sends the browser here with a top-level cross-site navigation,
// so this route checks the Host only (not the Origin): the signed transaction
// cookie, the state parameter and PKCE tie the code to the sign-in this browser
// started.
export async function GET(request: NextRequest) {
  if (!isApiRequestHostAllowed(request)) {
    return NextResponse.json({ error: "Untrusted API request" }, { status: 403 });
  }
  const settings = getOidcSettings();
  if (!settings) {
    return NextResponse.json({ error: "OIDC authentication is disabled" }, { status: 404 });
  }
  const secret = webSessionSecret();
  const transaction = unsealOidcTransaction(
    request.cookies.get(OIDC_TX_COOKIE)?.value,
    secret,
  );
  if (!transaction || !secret) {
    return loginFailure(request, "oidc_failed", "missing or expired sign-in state");
  }

  const providerError = request.nextUrl.searchParams.get("error");
  if (providerError) {
    return loginFailure(request, "oidc_failed", `provider returned ${providerError}`);
  }
  const state = request.nextUrl.searchParams.get("state");
  const code = request.nextUrl.searchParams.get("code");
  if (!state || !code || state !== transaction.state) {
    return loginFailure(request, "oidc_failed", "state or code mismatch");
  }

  try {
    const discovery = await getOidcDiscovery(settings);
    const idToken = await exchangeOidcCode(settings, discovery, {
      code,
      redirectUri: transaction.redirectUri,
      codeVerifier: transaction.codeVerifier,
    });
    const claims = await verifyIdToken(settings, discovery, idToken, { nonce: transaction.nonce });
    if (!isOidcAccessAllowed(settings, claims)) {
      return loginFailure(request, "oidc_not_allowed", `account ${claims.sub} is not in an allowed group`);
    }
    const label = claims.preferred_username ?? claims.email ?? claims.sub;
    console.info(`[web-auth] OIDC sign-in succeeded for ${label}`);

    const response = NextResponse.redirect(new URL(transaction.next, publicOrigin(request)));
    response.cookies.set({
      name: PI_WEB_SESSION_COOKIE,
      value: createWebSessionToken(secret),
      httpOnly: true,
      sameSite: "lax",
      secure: isSecureRequest(request),
      path: "/",
      maxAge: PI_WEB_SESSION_MAX_AGE,
    });
    clearTransactionCookie(response, request);
    return response;
  } catch (error) {
    return loginFailure(
      request,
      "oidc_failed",
      error instanceof Error ? error.message : String(error),
    );
  }
}
