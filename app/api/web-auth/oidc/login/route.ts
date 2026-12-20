import { NextRequest, NextResponse } from "next/server";
import { isApiRequestAllowed } from "@/lib/request-security";
import {
  createOidcLogin,
  oidcRedirectUri,
  OIDC_TX_COOKIE,
  OIDC_TX_MAX_AGE_SECONDS,
  publicOrigin,
  sealOidcTransaction,
} from "@/lib/oidc";
import { getOidcSettings, isSecureRequest, webSessionSecret } from "@/lib/web-auth";

export const dynamic = "force-dynamic";

export async function GET(request: NextRequest) {
  if (!isApiRequestAllowed(request)) {
    return NextResponse.json({ error: "Untrusted API request" }, { status: 403 });
  }
  const settings = getOidcSettings();
  if (!settings) {
    return NextResponse.json({ error: "OIDC authentication is disabled" }, { status: 404 });
  }
  const secret = webSessionSecret();
  if (!secret) {
    return NextResponse.json({ error: "Session signing is not configured" }, { status: 500 });
  }

  try {
    const redirectUri = oidcRedirectUri(settings, request);
    const next = request.nextUrl.searchParams.get("next");
    const { url, transaction } = await createOidcLogin(settings, { redirectUri, next });
    const response = NextResponse.redirect(url);
    response.cookies.set({
      name: OIDC_TX_COOKIE,
      value: sealOidcTransaction(transaction, secret),
      httpOnly: true,
      sameSite: "lax",
      secure: isSecureRequest(request),
      path: "/api/web-auth/oidc",
      maxAge: OIDC_TX_MAX_AGE_SECONDS,
    });
    return response;
  } catch (error) {
    console.warn(`[web-auth] OIDC sign-in could not start: ${error instanceof Error ? error.message : String(error)}`);
    return NextResponse.redirect(new URL("/login?error=oidc_failed", publicOrigin(request)));
  }
}
