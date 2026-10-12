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
 * performs the OAuth on YOUR machine — you first confirm your NexusTrade
 * account in your browser, then log in to Robinhood and approve — and attaches
 * the resulting tokens to that account by redeeming the single-use pairing
 * code. After that, NexusTrade handles every refresh server-side and this
 * command is never needed again unless the link expires.
 *
 * This file is the whole program. Zero dependencies. Node 18+.
 */

import * as crypto from "crypto";
import * as http from "http";
import { exec } from "child_process";
import * as readline from "readline/promises";

// ---------------------------------------------------------------------------
// Arguments
// ---------------------------------------------------------------------------

const args = process.argv.slice(2);
function option(name) {
  const index = args.indexOf(name);
  return index === -1 ? undefined : args[index + 1];
}

const REGISTER_URL = trustedUrl(
  "ROBINHOOD_REGISTER_URL",
  "https://agent.robinhood.com/oauth/trading/register",
  "robinhood.com"
);
const AUTH_URL = trustedUrl("ROBINHOOD_AUTH_URL", "https://robinhood.com/oauth", "robinhood.com");
const TOKEN_URL = trustedUrl(
  "ROBINHOOD_TOKEN_URL",
  "https://api.robinhood.com/oauth2/token/",
  "robinhood.com"
);
const MCP_RESOURCE = trustedUrl(
  "ROBINHOOD_MCP_URL",
  "https://agent.robinhood.com/mcp/trading",
  "robinhood.com"
);
const SCOPE = "internal";
const CALLBACK_PORT = Number(process.env.ROBINHOOD_CALLBACK_PORT || 3999);
const REDIRECT_URI = `http://localhost:${CALLBACK_PORT}/callback`;
const API_BASE = trustedUrl("NEXUSTRADE_API_URL", "https://nexustrade.io", "nexustrade.io")
  .replace(/\/+$/, "");
// Robinhood collapses every dynamic-client-registration call onto one shared
// client and REPLACES its redirect_uris in place. Registering only localhost
// would unregister the production redirect and break the web connect flow —
// so both are always registered together.
const REGISTER_REDIRECT_URIS = [
  REDIRECT_URI,
  "https://nexustrade.io/live-trading/robinhood",
];
// Matches the pairing code's lifetime on the server.
const WAIT_LIMIT_MS = 10 * 60 * 1000;

// Every endpoint override is limited to the owning service's domain (https)
// or this machine, because the authorization code and tokens flow through
// them. A command line someone else writes for you cannot point your
// Robinhood login at their server.
function trustedUrl(envName, fallback, domain) {
  const raw = process.env[envName] || fallback;
  let url;
  try {
    url = new URL(raw);
  } catch {
    console.error(`${envName} is not a valid URL: ${raw}`);
    process.exit(1);
  }
  const host = url.hostname.toLowerCase();
  const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(host);
  const owned = host === domain || host.endsWith(`.${domain}`);
  if (!(loopback || (owned && url.protocol === "https:"))) {
    console.error(
      `Refusing ${envName}=${url.origin}: only https://${domain} (or a subdomain) or localhost is allowed.`
    );
    process.exit(1);
  }
  return url.href;
}

if (args.includes("--api")) {
  console.error(
    "The --api flag was removed. Copy the command from your NexusTrade connect page again."
  );
  process.exit(1);
}

const pairingCode = option("--pair");
if (!pairingCode) {
  console.error(
    "Usage: npx nexustrade-robinhood-connect --pair <code from the NexusTrade connect page>\n" +
      "The code is shown on the Robinhood connect page and expires in 10 minutes."
  );
  process.exit(1);
}

const base64Url = (buf) =>
  buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

const escapeHtml = (text) =>
  String(text).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function openBrowser(url) {
  if (process.platform === "darwin") exec(`open "${url}"`);
  else if (process.platform === "win32") exec(`start "" "${url}"`);
  else exec(`xdg-open "${url}"`);
}

async function postNexusTrade(path, payload) {
  const res = await fetch(`${API_BASE}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const text = await res.text();
  let body = {};
  try {
    body = JSON.parse(text);
  } catch {
    // non-JSON error body
  }
  if (!res.ok) throw new Error(body.message ?? text);
  return body;
}

// ---------------------------------------------------------------------------
// Step 1: confirm the target NexusTrade account in this machine's browser
// ---------------------------------------------------------------------------
//
// The pairing code names the NexusTrade account that created it. The secret
// below never leaves this machine except through the confirm page this
// command opens here, so only someone signed in to that same account on this
// computer can approve it. A command someone else sent you cannot link your
// Robinhood to their account: their account is not the one you are signed in
// to, so the confirm page refuses and nothing is linked.

const confirmSecret = base64Url(crypto.randomBytes(32));

async function confirmTargetAccount() {
  const confirmUrl =
    `${API_BASE}/live-trading/robinhood/pair` +
    `#code=${encodeURIComponent(pairingCode)}&secret=${confirmSecret}`;

  console.log("\nStep 1 of 2: confirm your NexusTrade account.");
  console.log("A NexusTrade page is opening. Check that it shows YOUR account, then confirm.");
  openBrowser(confirmUrl);
  if (args.includes("--print-url")) {
    console.log("\nConfirm link (private to this run; never send it to anyone):\n");
    console.log(confirmUrl + "\n");
  } else {
    console.log("If nothing opens, run the command again with --print-url.\n");
  }

  const deadline = Date.now() + WAIT_LIMIT_MS;
  while (Date.now() < deadline) {
    const status = await postNexusTrade("/api/livetrading/robinhood/pairing/status", {
      pairingCode,
      confirmSecret,
    });
    if (status.confirmed) return status.account;
    if (status.refused) {
      throw new Error(
        "This command was created by a different NexusTrade account than the one signed in on this computer. " +
          "Nothing was linked. If someone sent you this command, do not run it again."
      );
    }
    await sleep(2000);
  }
  throw new Error("Timed out waiting for confirmation. Generate a new command and try again.");
}

async function confirmInTerminal(account) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  try {
    const answer = await rl.question(
      `\nLink your Robinhood login to the NexusTrade account ${account}? Type "yes" to continue: `
    );
    if (answer.trim().toLowerCase() !== "yes") {
      throw new Error("Cancelled. Nothing was linked.");
    }
  } finally {
    rl.close();
  }
}

// ---------------------------------------------------------------------------
// Step 2: OAuth 2.1 — dynamic client registration + PKCE (S256) + localhost
// ---------------------------------------------------------------------------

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

function resultPage(ok, message) {
  const color = ok ? "#22c55e" : "#ef4444";
  const tint = ok ? "rgba(34,197,94,0.15)" : "rgba(239,68,68,0.15)";
  const title = ok ? "Robinhood connected" : "Connection failed";
  const icon = ok ? "&#10003;" : "&#10005;";
  const next = ok
    ? '<p style="font-size:12px;color:#6b7280;margin:0;">Next: deploy a live portfolio on NexusTrade to start trading this account.</p>'
    : "";
  return `<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title} — NexusTrade</title>
</head>
<body style="margin:0;background:#111318;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;min-height:100vh;display:flex;align-items:center;justify-content:center;">
<div style="text-align:center;padding:48px 40px;background:#1a1a1a;border:1px solid #333333;border-radius:20px;max-width:420px;margin:24px;">
<div style="width:64px;height:64px;border-radius:50%;background:${tint};color:${color};font-size:30px;line-height:64px;margin:0 auto 20px;">${icon}</div>
<h1 style="font-size:22px;color:#ffffff;margin:0 0 10px;">${title}</h1>
<p style="font-size:14px;color:#9ca3af;line-height:1.6;margin:0 0 16px;">${escapeHtml(message)}</p>
${next}
</div>
</body>
</html>`;
}

/**
 * Listens on loopback only. Requests whose state does not match this run are
 * answered and ignored, so a stray or forged request cannot end the run. The
 * matching request's response is held open until the caller knows the result.
 */
function startCallbackServer(expectedState) {
  let settled = false;
  let resolveCallback;
  let rejectCallback;
  const callback = new Promise((resolve, reject) => {
    resolveCallback = resolve;
    rejectCallback = reject;
  });

  const handler = (req, res) => {
    const url = new URL(req.url || "", REDIRECT_URI);
    if (url.pathname !== "/callback") {
      res.writeHead(404).end();
      return;
    }
    if (url.searchParams.get("state") !== expectedState) {
      res
        .writeHead(400, { "Content-Type": "text/plain; charset=utf-8" })
        .end("This request does not belong to the running connect command.");
      return;
    }
    if (settled) {
      res.writeHead(409, { "Content-Type": "text/plain; charset=utf-8" }).end("Already handled.");
      return;
    }
    settled = true;
    const respond = (ok, message) =>
      res
        .writeHead(200, { "Content-Type": "text/html; charset=utf-8", Connection: "close" })
        .end(resultPage(ok, message));
    const code = url.searchParams.get("code");
    if (!code) {
      const reason =
        url.searchParams.get("error_description") ||
        url.searchParams.get("error") ||
        "Robinhood returned no authorization code.";
      respond(false, reason);
      rejectCallback(new Error(`Robinhood authorization failed: ${reason}`));
      return;
    }
    resolveCallback({ code, respond });
  };

  const servers = [];
  const listen = (host, required) =>
    new Promise((resolve, reject) => {
      const server = http.createServer(handler);
      server.once("error", (err) => {
        if (required) {
          reject(
            new Error(
              `Could not listen on ${host}:${CALLBACK_PORT} (${err.message}). ` +
                "Is another connect run still active?"
            )
          );
        } else resolve();
      });
      server.listen(CALLBACK_PORT, host, () => {
        servers.push(server);
        resolve();
      });
    });

  const timer = setTimeout(() => {
    if (!settled) {
      settled = true;
      rejectCallback(new Error("Timed out waiting for Robinhood approval."));
    }
  }, WAIT_LIMIT_MS);

  const close = () => {
    clearTimeout(timer);
    for (const server of servers) server.close();
  };

  // "localhost" may resolve to either loopback family; IPv6 is best effort.
  const ready = listen("127.0.0.1", true).then(() => listen("::1", false));
  return { ready, callback, close };
}

async function runOAuth(onTokens) {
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

  const callbackServer = startCallbackServer(state);
  try {
    await callbackServer.ready;

    console.log("\nStep 2 of 2: log in to Robinhood and approve.");
    console.log("(If nothing opens, paste this URL into a browser):\n");
    console.log(authorizeUrl + "\n");
    openBrowser(authorizeUrl);

    const { code, respond } = await callbackServer.callback;
    try {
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
      await onTokens({
        accessToken: body.access_token,
        refreshToken: body.refresh_token,
        expiresIn: body.expires_in,
      });
    } catch (err) {
      respond(false, `${err instanceof Error ? err.message : err} Return to your terminal for details.`);
      throw err;
    }
    respond(
      true,
      "Your account is linked to NexusTrade. You can close this window — the connect page updates automatically."
    );
  } finally {
    callbackServer.close();
  }
}

// ---------------------------------------------------------------------------
// Redeem: attach the tokens to the confirmed NexusTrade account
// ---------------------------------------------------------------------------

async function redeem(tokens) {
  console.log("Linking to your NexusTrade account…");
  try {
    await postNexusTrade("/api/livetrading/robinhood/redeem", {
      pairingCode,
      confirmSecret,
      accessToken: tokens.accessToken,
      refreshToken: tokens.refreshToken,
      expiresIn: tokens.expiresIn,
    });
  } catch (err) {
    throw new Error(`NexusTrade rejected the connection: ${err instanceof Error ? err.message : err}`);
  }
}

// ---------------------------------------------------------------------------

try {
  const account = await confirmTargetAccount();
  await confirmInTerminal(account);

  await runOAuth(redeem);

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
