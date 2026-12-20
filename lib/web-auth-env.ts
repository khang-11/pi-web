// Environment variables that guard this server or hold its sign-in secrets.
// Project commands, terminals and MCP servers must not inherit them (ADR 0001),
// and configuration values may not reference them. Client-safe: no runtime
// imports, so the browser's MCP parsers use the same list as the server.

export const WEB_AUTH_VARIABLES = [
  "PI_WEB_PASSWORD",
  "PI_WEB_OIDC_CLIENT_SECRET",
  "PI_WEB_SESSION_SECRET",
] as const;

/** The names joined for messages, e.g. "PI_WEB_PASSWORD, ...". */
export const WEB_AUTH_VARIABLE_LIST = `${WEB_AUTH_VARIABLES.slice(0, -1).join(", ")} or ${WEB_AUTH_VARIABLES[WEB_AUTH_VARIABLES.length - 1]}`;

/** Whether `name` is one of the sign-in secrets, compared as Windows resolves names. */
export function isWebAuthVariable(name: string): boolean {
  const comparable = name.toUpperCase();
  return WEB_AUTH_VARIABLES.some((variable) => variable === comparable);
}
