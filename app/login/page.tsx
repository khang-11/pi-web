"use client";

import Image from "next/image";
import { useEffect, useState, type FormEvent } from "react";
import { EyeIcon, EyeOffIcon } from "@/components/PasswordIcons";
import { I18nProvider, useI18n } from "@/hooks/useI18n";
import { safeLoginDestination } from "@/lib/login-destination";

interface WebAuthInfo {
  enabled?: boolean;
  passwordEnabled?: boolean;
  oidcEnabled?: boolean;
  oidcDisplayName?: string | null;
}

function nextParam(): string | null {
  return new URLSearchParams(window.location.search).get("next");
}

function safeDestination(): string {
  const destination = nextParam();
  return safeLoginDestination(destination, window.location.origin);
}

function oidcLoginHref(): string {
  const next = nextParam();
  return next
    ? `/api/web-auth/oidc/login?next=${encodeURIComponent(next)}`
    : "/api/web-auth/oidc/login";
}

function LoginForm() {
  const { t } = useI18n();
  const [authInfo, setAuthInfo] = useState<WebAuthInfo | null>(null);
  const [queryError] = useState(() => {
    if (typeof window === "undefined") return "";
    return new URLSearchParams(window.location.search).get("error") ?? "";
  });
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    let cancelled = false;
    void fetch("/api/web-auth")
      .then((response) => (response.ok ? response.json() : null))
      .then((data: WebAuthInfo | null) => {
        if (!cancelled) setAuthInfo(data ?? { passwordEnabled: true, oidcEnabled: false });
      })
      .catch(() => {
        if (!cancelled) setAuthInfo({ passwordEnabled: true, oidcEnabled: false });
      });
    return () => { cancelled = true; };
  }, []);

  const failureMessage = async (response: Response): Promise<string> => {
    if (response.status === 401) return t("auth.invalidPassword");
    if (response.status !== 429) return t("auth.loginFailed");
    const seconds = Number(response.headers.get("retry-after"));
    return t("auth.tooManyAttempts", { seconds: Number.isFinite(seconds) && seconds > 0 ? seconds : 1 });
  };

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const response = await fetch("/api/web-auth", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ password }),
      });
      if (!response.ok) {
        setError(await failureMessage(response));
        return;
      }
      window.location.replace(safeDestination());
    } catch {
      setError(t("auth.loginFailed"));
    } finally {
      setBusy(false);
    }
  };

  const visibilityLabel = showPassword ? t("auth.hidePassword") : t("auth.showPassword");
  const passwordEnabled = authInfo === null || authInfo.passwordEnabled !== false;
  const oidcEnabled = authInfo?.oidcEnabled === true;
  const displayedError = error || (
    queryError
      ? queryError === "oidc_not_allowed"
        ? t("auth.notAllowed")
        : t("auth.loginFailed")
      : ""
  );

  return (
    <main className="web-login-page">
      <div className="web-login-shell">
        <header className="web-login-brand">
          <Image src="/icons/icon-192.png" width={52} height={52} alt="" priority />
          <div>
            <h1>Pi Web</h1>
            <p>{t("auth.prompt")}</p>
          </div>
        </header>
        {authInfo === null ? null : (
          <>
            {oidcEnabled && (
              <a className="web-login-sso" href={oidcLoginHref()}>
                {t("auth.signInWith", { provider: authInfo.oidcDisplayName || "SSO" })}
              </a>
            )}
            {oidcEnabled && passwordEnabled && <p className="web-login-or">{t("auth.or")}</p>}
            {passwordEnabled && (
              <form className="web-login-form" onSubmit={submit}>
                <div className="web-login-composer">
                  <label className="web-login-label" htmlFor="web-login-password">{t("auth.password")}</label>
                  <input
                    id="web-login-password"
                    type={showPassword ? "text" : "password"}
                    value={password}
                    onChange={(event) => {
                      setPassword(event.target.value);
                      if (!event.target.value) setShowPassword(false);
                    }}
                    placeholder={t("auth.password")}
                    autoComplete="current-password"
                    autoFocus
                    required
                    disabled={busy}
                  />
                  <button
                    type="button"
                    className="web-login-reveal"
                    aria-label={visibilityLabel}
                    title={visibilityLabel}
                    onPointerDown={(event) => event.preventDefault()}
                    onMouseDown={(event) => event.preventDefault()}
                    onClick={() => setShowPassword((visible) => !visible)}
                  >
                    {showPassword ? <EyeOffIcon size={16} /> : <EyeIcon size={16} />}
                  </button>
                  <button type="submit" disabled={busy || !password}>
                    <svg width="14" height="14" viewBox="0 0 14 14" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                      <line x1="2" y1="7" x2="11" y2="7" />
                      <polyline points="7.5 3 12 7 7.5 11" />
                    </svg>
                    {busy ? t("auth.loggingIn") : t("auth.logIn")}
                  </button>
                </div>
              </form>
            )}
          </>
        )}
        <p className="web-login-error" role="alert" aria-live="polite">{displayedError}</p>
      </div>
    </main>
  );
}

export default function LoginPage() {
  return <I18nProvider><LoginForm /></I18nProvider>;
}
