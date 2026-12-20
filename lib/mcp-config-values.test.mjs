import assert from "node:assert/strict";
import test from "node:test";
import { createJiti } from "jiti";

const jiti = createJiti(import.meta.url, { tsconfigPaths: true });
const values = await jiti.import("./mcp-config-values.ts");
const transport = await jiti.import("./mcp-transport.ts");
const { configValueEnvVarNames, isCommandConfigValue } = await jiti.import("./mcp-import.ts");
const { loadPiSdkInternals } = await jiti.import("./pi-sdk-internals.ts");

const internals = await loadPiSdkInternals();
assert.equal(internals.ok, true, internals.reason);

test("the server uses the very same value walk and PI_WEB_PASSWORD rule", () => {
  assert.equal(transport.resolvedConfigValues, values.resolvedConfigValues);
  assert.equal(transport.findWebPasswordField, values.findWebPasswordField);
  assert.equal(transport.WEB_PASSWORD_VARIABLE, "PI_WEB_PASSWORD");
});

test("the browser's parsers find PI_WEB_PASSWORD where the SDK's do", () => {
  const browser = { isCommandConfigValue, getConfigValueEnvVarNames: configValueEnvVarNames };
  for (const config of [
    { command: "x", env: { A: "${PI_WEB_PASSWORD}" } },
    { command: "x", env: { A: "$pi_web_password" } },
    { command: "x", env: { A: "$$PI_WEB_PASSWORD" } },
    { command: "x", env: { A: "!echo $PI_WEB_PASSWORD" } },
    { url: "https://x.example/mcp", headers: { Authorization: "Bearer ${PI_WEB_PASSWORD}" } },
    { url: "https://x.example/mcp", oauth: { clientSecret: "${PI_WEB_PASSWORD}" } },
    { url: "https://x.example/mcp", env: { A: "${PI_WEB_PASSWORD}" } },
    { command: "x", headers: { A: "${PI_WEB_PASSWORD}" } },
    { command: "x", env: { A: "${PI_WEB_OIDC_CLIENT_SECRET}" } },
    { url: "https://x.example/mcp", headers: { Authorization: "Bearer $pi_web_session_secret" } },
    { command: "x", env: { A: "!printenv PI_WEB_OIDC_CLIENT_SECRET" } },
  ]) {
    assert.deepEqual(values.findWebPasswordField(config, browser), values.findWebPasswordField(config, internals), JSON.stringify(config));
  }
});

test("finds the OIDC client secret and session secret as well as the password", () => {
  const browser = { isCommandConfigValue, getConfigValueEnvVarNames: configValueEnvVarNames };
  for (const [config, variable] of [
    [{ command: "x", env: { A: "${PI_WEB_OIDC_CLIENT_SECRET}" } }, "PI_WEB_OIDC_CLIENT_SECRET"],
    [{ command: "x", env: { A: "$pi_web_session_secret" } }, "PI_WEB_SESSION_SECRET"],
    [{ url: "https://x.example/mcp", headers: { Authorization: "Bearer ${PI_WEB_OIDC_CLIENT_SECRET}" } }, "PI_WEB_OIDC_CLIENT_SECRET"],
  ]) {
    assert.equal(values.webAuthVariableIn(config.env?.A ?? config.headers.Authorization, browser), variable);
    assert.ok(values.findWebPasswordField(config, browser));
  }
  assert.equal(values.webAuthVariableIn("literal PI_WEB_PASSWORD", browser), undefined);
  assert.equal(values.webAuthVariableIn("${PI_WEB_OIDC_ISSUER}", browser), undefined);
});
