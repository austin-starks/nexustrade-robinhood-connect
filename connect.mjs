#!/usr/bin/env node
/**
 * nexustrade-robinhood-connect
 *
 * Connects a Robinhood account to NexusTrade in one command:
 *
 *   npx nexustrade-robinhood-connect --pair <code from the NexusTrade connect page>
 *
 * Why a command is needed at all: Robinhood's OAuth only completes when the
 * redirect lands on localhost (or an allowlisted commercial platform), so a
 * cloud web app cannot receive the authorization directly. This command
 * performs the OAuth on YOUR machine — a browser window opens, you log in and
 * approve — then attaches the resulting tokens to your NexusTrade account by
 * redeeming the pairing code. After that, NexusTrade handles every refresh
 * server-side and this command is never needed again unless the link expires.
 *
 * This file is the whole program. Zero dependencies. Node 18+.
 */

import * as crypto from "crypto";
import * as http from "http";
import { exec } from "child_process";

const REGISTER_URL =
  process.env.ROBINHOOD_REGISTER_URL ||
  "https://agent.robinhood.com/oauth/trading/register";
const AUTH_URL = process.env.ROBINHOOD_AUTH_URL || "https://robinhood.com/oauth";
const TOKEN_URL =
  process.env.ROBINHOOD_TOKEN_URL || "https://api.robinhood.com/oauth2/token/";
const MCP_RESOURCE =
  process.env.ROBINHOOD_MCP_URL || "https://agent.robinhood.com/mcp/trading";
const SCOPE = "internal";
const CALLBACK_PORT = Number(process.env.ROBINHOOD_CALLBACK_PORT || 3999);
const REDIRECT_URI = `http://localhost:${CALLBACK_PORT}/callback`;
const API_BASE =
  process.env.NEXUSTRADE_API_URL || "https://nexustrade.io";
// Robinhood collapses every dynamic-client-registration call onto one shared
// client and REPLACES its redirect_uris in place. Registering only localhost
// would unregister the production redirect and break the web connect flow —
// so both are always registered together.
const REGISTER_REDIRECT_URIS = [
  REDIRECT_URI,
  "https://nexustrade.io/live-trading/robinhood",
];

// ---------------------------------------------------------------------------
// Arguments
// ---------------------------------------------------------------------------

const args = process.argv.slice(2);
function option(name) {
  const index = args.indexOf(name);
  return index === -1 ? undefined : args[index + 1];
}

const pairingCode = option("--pair");
if (!pairingCode) {
  console.error(
    "Usage: npx nexustrade-robinhood-connect --pair <code from the NexusTrade connect page>\n" +
      "The code is shown on the Robinhood connect page and expires in 10 minutes."
  );
  process.exit(1);
}

// ---------------------------------------------------------------------------
// OAuth 2.1: dynamic client registration + PKCE (S256) + localhost callback
// ---------------------------------------------------------------------------

const base64Url = (buf) =>
  buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function registerClient() {
  const res = await fetch(REGISTER_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({
      client_name: "NexusTrade",
      redirect_uris: REGISTER_REDIRECT_URIS,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
      scope: SCOPE,
    }),
  });
  if (!res.ok) throw new Error(`Registration failed ${res.status}: ${await res.text()}`);
  const body = await res.json();
  if (!body.client_id) throw new Error("Registration returned no client_id");
  return body.client_id;
}

/** Resolves with the authorization code once the browser lands back on localhost. */
function waitForCode(expectedState) {
  const connectedPage = `<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Robinhood connected — NexusTrade</title>
</head>
<body style="margin:0;background:#111318;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;min-height:100vh;display:flex;align-items:center;justify-content:center;">
<div style="text-align:center;padding:48px 40px;background:#1a1a1a;border:1px solid #333333;border-radius:20px;max-width:420px;margin:24px;">
<div style="width:64px;height:64px;border-radius:50%;background:rgba(34,197,94,0.15);color:#22c55e;font-size:30px;line-height:64px;margin:0 auto 20px;">&#10003;</div>
<h1 style="font-size:22px;color:#ffffff;margin:0 0 10px;">Robinhood connected</h1>
<p style="font-size:14px;color:#9ca3af;line-height:1.6;margin:0 0 16px;">Your account is linked to NexusTrade. You can close this window &mdash; the connect page updates automatically.</p>
<p style="font-size:12px;color:#6b7280;margin:0;">Next: deploy a live portfolio on NexusTrade to start trading this account.</p>
</div>
</body>
</html>`;
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      const url = new URL(req.url || "", REDIRECT_URI);
      if (url.pathname !== "/callback") {
        res.writeHead(404).end();
        return;
      }
      const code = url.searchParams.get("code");
      const state = url.searchParams.get("state");
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(connectedPage);
      server.close();
      if (!code) return reject(new Error("No code in callback"));
      if (state !== expectedState) return reject(new Error("State mismatch (CSRF)"));
      resolve(code);
    });
    server.listen(CALLBACK_PORT);
    server.on("error", (err) => {
      reject(
        new Error(
          `Could not listen on localhost:${CALLBACK_PORT} (${err.message}). ` +
            "Is another connect run still active?"
        )
      );
    });
  });
}

async function runOAuth() {
  const clientId = await registerClient();
  const verifier = base64Url(crypto.randomBytes(32));
  const challenge = base64Url(crypto.createHash("sha256").update(verifier).digest());
  const state = base64Url(crypto.randomBytes(16));

  const authorizeUrl =
    `${AUTH_URL}?response_type=code` +
    `&client_id=${encodeURIComponent(clientId)}` +
    `&redirect_uri=${encodeURIComponent(REDIRECT_URI)}` +
    `&state=${state}` +
    `&code_challenge=${challenge}&code_challenge_method=S256` +
    `&scope=${SCOPE}` +
    `&resource=${encodeURIComponent(MCP_RESOURCE)}`;

  console.log("\nA browser window is opening — log in to Robinhood and approve.");
  console.log("(If nothing opens, paste this URL into a browser):\n");
  console.log(authorizeUrl + "\n");
  if (process.platform === "darwin") exec(`open "${authorizeUrl}"`);
  else if (process.platform === "win32") exec(`start "" "${authorizeUrl}"`);
  else exec(`xdg-open "${authorizeUrl}"`);

  const code = await waitForCode(state);

  const res = await fetch(TOKEN_URL, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: REDIRECT_URI,
      client_id: clientId,
      code_verifier: verifier,
      resource: MCP_RESOURCE,
    }),
  });
  if (!res.ok) throw new Error(`Token exchange failed ${res.status}: ${await res.text()}`);
  const body = await res.json();
  if (!body.access_token) throw new Error("Token exchange returned no access_token");
  return {
    accessToken: body.access_token,
    refreshToken: body.refresh_token,
    expiresIn: body.expires_in,
  };
}

// ---------------------------------------------------------------------------
// Redeem: attach the tokens to the NexusTrade account the pairing code names
// ---------------------------------------------------------------------------

async function redeem(tokens) {
  const res = await fetch(`${API_BASE}/api/livetrading/robinhood/redeem`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      pairingCode,
      accessToken: tokens.accessToken,
      refreshToken: tokens.refreshToken,
      expiresIn: tokens.expiresIn,
    }),
  });
  const body = await res.text();
  if (!res.ok) {
    let message = body;
    try {
      message = JSON.parse(body).message ?? body;
    } catch {
      // keep the raw body
    }
    throw new Error(`NexusTrade rejected the connection: ${message}`);
  }
}

// ---------------------------------------------------------------------------

try {
  console.log("Connecting to Robinhood on this machine…");
  const tokens = await runOAuth();

  console.log("Linking to your NexusTrade account…");
  await redeem(tokens);

  console.log(
    "\nDone! Your Robinhood account is connected to NexusTrade.\n" +
      "Return to the connect page — it should already show you as connected.\n" +
      "From here, NexusTrade refreshes the connection server-side; you only\n" +
      "need this command again if the link ever expires."
  );
} catch (err) {
  console.error(`\nError: ${err instanceof Error ? err.message : err}`);
  process.exit(1);
}
