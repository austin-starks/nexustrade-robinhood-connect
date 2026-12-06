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
import * as fs from "fs";
import * as http from "http";
import * as path from "path";
import { execFile } from "child_process";
import * as readline from "readline/promises";
import { fileURLToPath } from "url";

const SCOPE = "internal";
const DEFAULT_CALLBACK_PORT = 3999;
// Matches the pairing code's lifetime on the server (shared across confirm + OAuth).
const WAIT_LIMIT_MS = 10 * 60 * 1000;
const FETCH_TIMEOUT_MS = 30 * 1000;
const POLL_INTERVAL_MS = 2000;
const REDEEM_MAX_ATTEMPTS = 4;
const REDEEM_RETRY_DELAY_MS = 1000;
const MAX_ERROR_BODY_BYTES = 8 * 1024;
const MAX_JSON_BODY_BYTES = 1024 * 1024;
const IPV6_UNAVAILABLE_CODES = new Set(["EADDRNOTAVAIL", "EAFNOSUPPORT", "EPROTONOSUPPORT"]);

const CALLBACK_SECURITY_HEADERS = Object.freeze({
  "Cache-Control": "no-store",
  "Referrer-Policy": "no-referrer",
  "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
  Connection: "close",
});

// ---------------------------------------------------------------------------
// Arguments & configuration validation
// ---------------------------------------------------------------------------

export function option(name, argv = process.argv.slice(2)) {
  const prefix = `${name}=`;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === name) {
      const value = argv[i + 1];
      if (value === undefined || value === "" || value.startsWith("-")) {
        throw new Error(`Missing value for ${name}.`);
      }
      return value;
    }
    if (arg.startsWith(prefix)) {
      const value = arg.slice(prefix.length);
      if (value === "" || value.startsWith("-")) {
        throw new Error(`Missing value for ${name}.`);
      }
      return value;
    }
  }
  return undefined;
}

export function parseCallbackPort(raw, defaultPort = DEFAULT_CALLBACK_PORT) {
  if (raw === undefined || raw === null || raw === "") {
    return defaultPort;
  }
  const str = String(raw).trim();
  if (!/^\d+$/.test(str)) {
    throw new Error(
      `ROBINHOOD_CALLBACK_PORT must be an integer between 1 and 65535 (got "${raw}").`
    );
  }
  const port = Number(str);
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) {
    throw new Error(
      `ROBINHOOD_CALLBACK_PORT must be an integer between 1 and 65535 (got "${raw}").`
    );
  }
  return port;
}

// Every endpoint override is limited to the owning service's domain (https)
// or this machine (http/https), because the authorization code and tokens flow
// through them. A command line someone else writes for you cannot point your
// Robinhood login at their server.
export function trustedUrl(envName, fallback, domain, env = process.env) {
  const raw = env[envName] || fallback;
  if (typeof raw !== "string" || raw.length === 0 || /[\x00-\x1f\x7f\s]/.test(raw)) {
    throw new Error(`${envName} is not a valid URL: ${raw}`);
  }
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new Error(`${envName} is not a valid URL: ${raw}`);
  }
  if (url.username || url.password) {
    throw new Error(`Refusing ${envName}: credentials in URL are not allowed.`);
  }
  const host = url.hostname.toLowerCase();
  const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(host);
  const normalizedDomain = domain.toLowerCase();
  const owned = host === normalizedDomain || host.endsWith(`.${normalizedDomain}`);
  const allowed =
    (loopback && (url.protocol === "http:" || url.protocol === "https:")) ||
    (owned && url.protocol === "https:");
  if (!allowed) {
    throw new Error(
      `Refusing ${envName}=${url.origin}: only https://${domain} (or a subdomain) or http(s)://localhost is allowed.`
    );
  }
  if (url.search || url.hash || raw.includes("?") || raw.includes("#")) {
    throw new Error(
      `Refusing ${envName}: query strings and fragments are not allowed in endpoint URLs.`
    );
  }
  if (!/^[A-Za-z0-9/._~:-]*$/.test(url.pathname)) {
    throw new Error(
      `Refusing ${envName}: endpoint path contains disallowed characters.`
    );
  }
  return url.href;
}

export const base64Url = (buf) =>
  buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

export const escapeHtml = (text) =>
  String(text).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// ---------------------------------------------------------------------------
// Safe browser launcher (no shell interpolation)
// ---------------------------------------------------------------------------

export function validateBrowserUrl(rawUrl) {
  if (typeof rawUrl !== "string" || rawUrl.length === 0) {
    throw new Error("Refusing to open empty URL in browser.");
  }
  if (/[\x00-\x1f\x7f\s"]/.test(rawUrl)) {
    throw new Error("Refusing to open URL containing whitespace, quotes, or control characters.");
  }
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("Refusing to open invalid URL in browser.");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`Refusing to open URL with unsupported scheme: ${parsed.protocol}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("Refusing to open URL containing embedded credentials.");
  }
  if (/[\x00-\x1f\x7f\s"]/.test(parsed.href)) {
    throw new Error("Refusing to open URL with unsafe serialized characters.");
  }
  return parsed.href;
}

export function getBrowserCommand(safeUrl, platform = process.platform, env = process.env) {
  if (platform === "darwin") return ["open", [safeUrl]];
  // Avoid cmd.exe on Windows: cmd parses '&' (present in OAuth query/fragment URLs)
  // and other metacharacters even with shell: false. rundll32 url.dll,FileProtocolHandler
  // delegates directly to ShellExecute with zero shell parsing.
  if (platform === "win32") {
    const rundll32 = path.win32.join(
      env.SystemRoot || "C:\\Windows",
      "System32",
      "rundll32.exe"
    );
    return [rundll32, ["url.dll,FileProtocolHandler", safeUrl]];
  }
  return ["xdg-open", [safeUrl]];
}

export function openBrowser(rawUrl, options = {}) {
  const safeUrl = validateBrowserUrl(rawUrl);
  const platform = options.platform ?? process.platform;
  const env = options.env ?? process.env;
  const runner = options.execFile ?? execFile;
  const log = options.log ?? console.log;
  const [command, commandArgs] = getBrowserCommand(safeUrl, platform, env);

  let handledError = false;
  const handleError = (err) => {
    if (!err || handledError) return;
    handledError = true;
    if (typeof options.onError === "function") {
      options.onError(err, safeUrl);
    } else {
      log(`\nCould not open a browser automatically. Open this URL manually:\n${safeUrl}\n`);
    }
  };

  try {
    const child = runner(
      command,
      commandArgs,
      { shell: false, windowsHide: true },
      (err) => {
        if (err) handleError(err);
      }
    );
    if (child && typeof child.on === "function") {
      child.on("error", handleError);
    }
    return child;
  } catch (err) {
    handleError(err);
    return undefined;
  }
}

// ---------------------------------------------------------------------------
// HTTP helpers
// ---------------------------------------------------------------------------

export class HttpError extends Error {
  constructor(message, status) {
    super(message);
    this.name = "HttpError";
    this.status = status;
  }
}

export class ResponseFormatError extends Error {
  constructor(message, status) {
    super(message);
    this.name = "ResponseFormatError";
    this.status = status;
  }
}

export function isTransientError(err) {
  if (err instanceof ResponseFormatError) {
    return false;
  }
  if (err instanceof HttpError) {
    return err.status >= 500 || err.status === 429 || err.status === 408;
  }
  // Network errors, timeouts (DOMException TimeoutError / AbortError), DNS/socket hiccups
  return err instanceof Error || (typeof DOMException !== "undefined" && err instanceof DOMException);
}

export function isRetryableRedeemError(err) {
  if (err instanceof HttpError) {
    return err.status >= 500;
  }
  return isTransientError(err);
}

async function readResponseTextBounded(res, maxBytes) {
  const limit = Number.isFinite(maxBytes) ? Math.max(0, Math.floor(maxBytes)) : MAX_ERROR_BODY_BYTES;
  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const chunks = [];
    let totalBytes = 0;
    let truncated = false;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        const remaining = limit - totalBytes;
        if (value.byteLength > remaining) {
          if (remaining > 0) {
            chunks.push(value.subarray(0, remaining));
            totalBytes += remaining;
          }
          truncated = true;
          await reader.cancel().catch(() => {});
          break;
        }
        chunks.push(value);
        totalBytes += value.byteLength;
      }
    } finally {
      try {
        reader.releaseLock();
      } catch {
        // Already released or closed.
      }
    }
    const text =
      chunks.length === 0 ? "" : new TextDecoder("utf-8").decode(Buffer.concat(chunks));
    return { text, truncated };
  }
  if (res.body === null) {
    return { text: "", truncated: false };
  }
  if (typeof res.text === "function") {
    const text = await res.text();
    const buf = Buffer.from(text, "utf8");
    if (buf.byteLength <= limit) {
      return { text, truncated: false };
    }
    return {
      text: new TextDecoder("utf-8").decode(buf.subarray(0, limit)),
      truncated: true,
    };
  }
  return { text: null, truncated: false };
}

export async function readTextWithLimit(res, maxBytes = MAX_ERROR_BODY_BYTES) {
  const { text, truncated } = await readResponseTextBounded(res, maxBytes);
  if (text === null) return "";
  return truncated ? `${text}… [truncated]` : text;
}

export async function parseJsonResponse(res, contextLabel, maxBytes = MAX_JSON_BODY_BYTES) {
  const { text, truncated } = await readResponseTextBounded(res, maxBytes);
  let body;
  if (text !== null) {
    if (truncated) {
      throw new ResponseFormatError(
        `${contextLabel} response exceeded ${maxBytes} bytes (HTTP ${res.status}).`,
        res.status
      );
    }
    try {
      body = JSON.parse(text);
    } catch {
      throw new ResponseFormatError(
        `${contextLabel} returned invalid JSON (HTTP ${res.status}).`,
        res.status
      );
    }
  } else if (typeof res.json === "function") {
    try {
      body = await res.json();
    } catch {
      throw new ResponseFormatError(
        `${contextLabel} returned invalid JSON (HTTP ${res.status}).`,
        res.status
      );
    }
  } else {
    throw new ResponseFormatError(
      `${contextLabel} returned an unreadable response (HTTP ${res.status}).`,
      res.status
    );
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new ResponseFormatError(
      `${contextLabel} returned an unexpected JSON response (HTTP ${res.status}).`,
      res.status
    );
  }
  return body;
}

export async function postNexusTrade(path, payload, options = {}) {
  const apiBase = options.apiBase;
  const fetchFn = options.fetchFn ?? fetch;
  const timeoutMs = options.timeoutMs ?? FETCH_TIMEOUT_MS;
  const res = await fetchFn(`${apiBase}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) {
    const text = await readTextWithLimit(res);
    let message = text;
    try {
      const parsed = JSON.parse(text);
      if (parsed && typeof parsed === "object" && typeof parsed.message === "string") {
        message = parsed.message;
      }
    } catch {
      // non-JSON or truncated error body
    }
    throw new HttpError(message, res.status);
  }
  const { text, truncated } = await readResponseTextBounded(res, MAX_JSON_BODY_BYTES);
  if (text === null) {
    return {};
  }
  if (truncated) {
    throw new ResponseFormatError(
      `NexusTrade response exceeded ${MAX_JSON_BODY_BYTES} bytes (HTTP ${res.status}).`,
      res.status
    );
  }
  if (!text.trim()) {
    return {};
  }
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    throw new ResponseFormatError(`NexusTrade returned invalid JSON (HTTP ${res.status}).`, res.status);
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) {
    throw new ResponseFormatError(
      `NexusTrade returned an unexpected JSON response (HTTP ${res.status}).`,
      res.status
    );
  }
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

export async function confirmTargetAccount(options) {
  const {
    apiBase,
    pairingCode,
    confirmSecret,
    deadline,
    printUrl = false,
    pollIntervalMs = POLL_INTERVAL_MS,
    postFn = (path, payload, opts) => postNexusTrade(path, payload, { ...opts, apiBase }),
    openBrowserFn = openBrowser,
    sleepFn = sleep,
    log = console.log,
  } = options;

  const confirmUrl =
    `${apiBase}/live-trading/robinhood/pair` +
    `#code=${encodeURIComponent(pairingCode)}&secret=${confirmSecret}`;

  log("\nStep 1 of 2: confirm your NexusTrade account.");
  log("A NexusTrade page is opening. Check that it shows YOUR account, then confirm.");

  let printedConfirmUrl = false;
  openBrowserFn(confirmUrl, {
    onError: () => {
      if (!printUrl && !printedConfirmUrl) {
        printedConfirmUrl = true;
        log("\nCould not open a browser automatically.");
        log("Confirm link (private to this run; never send it to anyone):\n");
        log(confirmUrl + "\n");
      }
    },
  });
  if (printUrl) {
    printedConfirmUrl = true;
    log("\nConfirm link (private to this run; never send it to anyone):\n");
    log(confirmUrl + "\n");
  } else if (!printedConfirmUrl) {
    log("If nothing opens, run the command again with --print-url.\n");
  }

  let consecutiveErrors = 0;
  while (Date.now() < deadline) {
    let status;
    try {
      const remaining = deadline - Date.now();
      status = await postFn(
        "/api/livetrading/robinhood/pairing/status",
        { pairingCode, confirmSecret },
        { timeoutMs: Math.min(FETCH_TIMEOUT_MS, Math.max(1_000, remaining)) }
      );
      consecutiveErrors = 0;
    } catch (err) {
      if (!isTransientError(err)) {
        throw err;
      }
      consecutiveErrors += 1;
      if (consecutiveErrors === 1) {
        log("Temporary error checking confirmation status; retrying…");
      }
      const remainingAfter = deadline - Date.now();
      if (remainingAfter <= 0) break;
      const delayMs = Math.min(pollIntervalMs * Math.min(consecutiveErrors + 1, 5), remainingAfter);
      await sleepFn(delayMs);
      continue;
    }
    if (status.confirmed) {
      if (
        typeof status.account !== "string" ||
        !status.account.trim() ||
        /[\x00-\x1f\x7f]/.test(status.account)
      ) {
        throw new Error(
          "NexusTrade confirmed the pairing without identifying the target account."
        );
      }
      return status.account.trim();
    }
    if (status.refused) {
      throw new Error(
        "This command was created by a different NexusTrade account than the one signed in on this computer. " +
          "Nothing was linked. If someone sent you this command, do not run it again."
      );
    }
    const remainingAfter = deadline - Date.now();
    if (remainingAfter <= 0) break;
    await sleepFn(Math.min(pollIntervalMs, remainingAfter));
  }
  throw new Error("Timed out waiting for confirmation. Generate a new command and try again.");
}

export async function confirmInTerminal(account, options = {}) {
  if (typeof account !== "string" || !account.trim() || /[\x00-\x1f\x7f]/.test(account)) {
    throw new Error("Refusing to link: target NexusTrade account was not provided or is invalid.");
  }
  const input = options.input ?? process.stdin;
  const output = options.output ?? process.stdout;
  const deadline = options.deadline;
  if (!input.isTTY) {
    throw new Error(
      "Interactive terminal required to confirm linking your Robinhood account. Re-run this command in a terminal."
    );
  }
  let remaining = null;
  if (deadline !== undefined) {
    if (typeof deadline !== "number" || !Number.isFinite(deadline)) {
      throw new Error("Invalid deadline.");
    }
    remaining = deadline - Date.now();
    if (remaining <= 0) {
      throw new Error(
        "Pairing code expired while waiting for terminal confirmation. Generate a new command and try again."
      );
    }
  }
  if (input.readableEnded || input.destroyed) {
    throw new Error("Cancelled. Nothing was linked.");
  }
  const rl = readline.createInterface({ input, output });
  const abortController = new AbortController();
  let timedOut = false;
  let timer = null;
  if (remaining !== null) {
    timer = setTimeout(() => {
      timedOut = true;
      abortController.abort();
    }, Math.min(remaining, 0x7fffffff));
  }
  const onClose = () => abortController.abort();
  rl.once("close", onClose);
  try {
    let answer;
    try {
      answer = await rl.question(
        `\nLink your Robinhood login to the NexusTrade account ${account.trim()}? Type "yes" to continue: `,
        { signal: abortController.signal }
      );
    } catch {
      if (timedOut) {
        throw new Error(
          "Pairing code expired while waiting for terminal confirmation. Generate a new command and try again."
        );
      }
      throw new Error("Cancelled. Nothing was linked.");
    }
    if (timedOut || (deadline !== undefined && Date.now() >= deadline)) {
      throw new Error(
        "Pairing code expired while waiting for terminal confirmation. Generate a new command and try again."
      );
    }
    if (answer.trim().toLowerCase() !== "yes") {
      throw new Error("Cancelled. Nothing was linked.");
    }
  } finally {
    if (timer !== null) {
      clearTimeout(timer);
    }
    rl.off("close", onClose);
    rl.close();
  }
}

// ---------------------------------------------------------------------------
// Step 2: OAuth 2.1 — dynamic client registration + PKCE (S256) + localhost
// ---------------------------------------------------------------------------

export async function registerClient(options) {
  const {
    registerUrl,
    redirectUris,
    fetchFn = fetch,
    timeoutMs = FETCH_TIMEOUT_MS,
  } = options;
  const res = await fetchFn(registerUrl, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify({
      client_name: "NexusTrade",
      redirect_uris: redirectUris,
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
      scope: SCOPE,
    }),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) {
    throw new Error(`Registration failed ${res.status}: ${await readTextWithLimit(res)}`);
  }
  const body = await parseJsonResponse(res, "Registration");
  if (typeof body.client_id !== "string" || !body.client_id) {
    throw new Error("Registration returned no client_id");
  }
  return body.client_id;
}

export function resultPage(ok, message) {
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

export function timingSafeStringEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function isAllowedLoopbackHost(hostHeader, expectedPort) {
  if (typeof hostHeader !== "string" || !hostHeader.trim()) return false;
  const normalized = hostHeader.trim().toLowerCase();
  if (
    normalized === `localhost:${expectedPort}` ||
    normalized === `127.0.0.1:${expectedPort}` ||
    normalized === `[::1]:${expectedPort}`
  ) {
    return true;
  }
  if (
    expectedPort === 80 &&
    (normalized === "localhost" || normalized === "127.0.0.1" || normalized === "[::1]")
  ) {
    return true;
  }
  return false;
}

/**
 * Listens on loopback only. Requests whose state does not match this run are
 * answered and ignored, so a stray or forged request cannot end the run. The
 * matching request's response is held open until the caller knows the result.
 */
export function startCallbackServer(expectedState, options = {}) {
  if (typeof expectedState !== "string" || expectedState.length === 0) {
    throw new Error("expectedState must be a non-empty string.");
  }
  const requestedPort = options.port ?? DEFAULT_CALLBACK_PORT;
  const timeoutMs = options.timeoutMs ?? WAIT_LIMIT_MS;
  const listenIpv6 = options.listenIpv6 ?? true;
  const createServer = options.createServer ?? http.createServer;

  let boundPort = requestedPort;
  let settled = false;
  let closed = false;
  let resolveCallback;
  let rejectCallback;
  const callback = new Promise((resolve, reject) => {
    resolveCallback = resolve;
    rejectCallback = reject;
  });

  const handler = (req, res) => {
    if (req.method !== "GET") {
      res
        .writeHead(405, {
          ...CALLBACK_SECURITY_HEADERS,
          Allow: "GET",
          "Content-Type": "text/plain; charset=utf-8",
        })
        .end("Method Not Allowed");
      return;
    }

    if (!isAllowedLoopbackHost(req.headers.host, boundPort)) {
      res
        .writeHead(403, {
          ...CALLBACK_SECURITY_HEADERS,
          "Content-Type": "text/plain; charset=utf-8",
        })
        .end("Forbidden host.");
      return;
    }

    let url;
    try {
      const rawUrl = req.url || "";
      const expectedOrigin = `http://localhost:${boundPort}`;
      if (!rawUrl.startsWith("/") || rawUrl.startsWith("//") || rawUrl.startsWith("/\\")) {
        throw new TypeError("Request target must be origin-form.");
      }
      url = new URL(rawUrl, expectedOrigin);
      if (url.origin !== expectedOrigin) {
        throw new TypeError("Request target resolved outside loopback origin.");
      }
    } catch {
      res
        .writeHead(400, {
          ...CALLBACK_SECURITY_HEADERS,
          "Content-Type": "text/plain; charset=utf-8",
        })
        .end("Bad Request");
      return;
    }

    if (url.pathname !== "/callback") {
      res.writeHead(404, CALLBACK_SECURITY_HEADERS).end();
      return;
    }

    if (!timingSafeStringEqual(url.searchParams.get("state"), expectedState)) {
      res
        .writeHead(400, {
          ...CALLBACK_SECURITY_HEADERS,
          "Content-Type": "text/plain; charset=utf-8",
        })
        .end("This request does not belong to the running connect command.");
      return;
    }

    if (settled) {
      res
        .writeHead(409, {
          ...CALLBACK_SECURITY_HEADERS,
          "Content-Type": "text/plain; charset=utf-8",
        })
        .end("Already handled.");
      return;
    }

    settled = true;
    const respond = (ok, message) =>
      new Promise((resolve) => {
        if (res.writableEnded || res.destroyed) {
          resolve();
          return;
        }
        let done = false;
        const finish = () => {
          if (done) return;
          done = true;
          clearTimeout(flushGuard);
          resolve();
        };
        const flushGuard = setTimeout(finish, 250);
        flushGuard.unref?.();
        res.once("close", finish);
        res.once("error", finish);
        res.writeHead(200, {
          ...CALLBACK_SECURITY_HEADERS,
          "Content-Type": "text/html; charset=utf-8",
        });
        res.end(resultPage(ok, message));
      });

    const code = url.searchParams.get("code");
    if (!code) {
      const reason =
        url.searchParams.get("error_description") ||
        url.searchParams.get("error") ||
        "Robinhood returned no authorization code.";
      respond(false, reason).finally(() => {
        rejectCallback(new Error(`Robinhood authorization failed: ${reason}`));
      });
      return;
    }
    resolveCallback({ code, respond });
  };

  const servers = [];
  const closingPromises = [];

  // Prevent UnhandledPromiseRejection if a timeout or error callback settles
  // before the caller awaits `callback`; awaiting `callback` still rethrows.
  callback.catch(() => {});

  let timer = null;

  const closeServer = (server) => {
    const promise = new Promise((resolve) => {
      try {
        server.close(() => resolve());
        server.closeAllConnections?.();
      } catch {
        resolve();
      }
    });
    closingPromises.push(promise);
    return promise;
  };

  const closeServers = () => {
    closed = true;
    if (timer !== null) {
      clearTimeout(timer);
      timer = null;
    }
    const activeServers = servers.splice(0, servers.length);
    for (const server of activeServers) {
      closeServer(server);
    }
    return Promise.all(closingPromises);
  };

  const close = () => {
    void closeServers();
  };

  const listen = (host, portToBind, required) =>
    new Promise((resolve, reject) => {
      const server = createServer(handler);
      const onError = (err) => {
        // Only ignore IPv6 errors that indicate IPv6 loopback is unavailable on
        // this host. Collisions (EADDRINUSE) or permission errors (EACCES) must
        // fail closed so another local process cannot shadow localhost on ::1.
        if (!required && err && IPV6_UNAVAILABLE_CODES.has(err.code)) {
          resolve();
          return;
        }
        const displayHost = host.includes(":") ? `[${host}]` : host;
        const hint =
          err?.code === "EADDRINUSE"
            ? " Another process is already listening on this loopback port (is another connect run still active?)."
            : err?.code === "EACCES"
              ? " Permission denied binding this loopback port."
              : " Is another connect run still active?";
        closeServers().finally(() => {
          reject(
            new Error(
              `Could not listen on ${displayHost}:${portToBind} (${err?.message ?? err}).${hint}`
            )
          );
        });
      };
      server.once("error", onError);
      try {
        server.listen(portToBind, host, () => {
          server.off?.("error", onError);
          if (closed) {
            closeServer(server);
            resolve();
            return;
          }
          const addr = server.address();
          if (required && addr && typeof addr === "object") {
            boundPort = addr.port;
          }
          servers.push(server);
          resolve();
        });
      } catch (err) {
        server.off?.("error", onError);
        onError(err);
      }
    });

  // "localhost" may resolve to either loopback family; bind IPv4 and IPv6
  // unless IPv6 loopback is unavailable on this host.
  const ready = listen("127.0.0.1", requestedPort, true)
    .then(() => (!closed && listenIpv6 ? listen("::1", boundPort, false) : undefined))
    .then(() => {
      if (!closed && !settled) {
        timer = setTimeout(() => {
          if (!settled) {
            settled = true;
            rejectCallback(new Error("Timed out waiting for Robinhood approval."));
          }
        }, Math.max(1, timeoutMs));
      }
      return { port: boundPort };
    });

  return { ready, callback, close };
}

export async function runOAuth(onTokens, options) {
  const {
    registerUrl,
    authUrl,
    tokenUrl,
    mcpResource,
    callbackPort,
    deadline,
    fetchFn = fetch,
    openBrowserFn = openBrowser,
    log = console.log,
  } = options;

  const checkDeadline = () => {
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      throw new Error("Pairing code expired before Robinhood authorization completed. Generate a new command and try again.");
    }
    return remaining;
  };

  const redirectUri = `http://localhost:${callbackPort}/callback`;
  // Robinhood collapses every dynamic-client-registration call onto one shared
  // client and REPLACES its redirect_uris in place. Registering only localhost
  // would unregister the production redirect and break the web connect flow —
  // so both are always registered together.
  const registerRedirectUris = [
    redirectUri,
    "https://nexustrade.io/live-trading/robinhood",
  ];

  const remainingBeforeRegister = checkDeadline();
  const clientId = await registerClient({
    registerUrl,
    redirectUris: registerRedirectUris,
    fetchFn,
    timeoutMs: Math.min(FETCH_TIMEOUT_MS, Math.max(1_000, remainingBeforeRegister)),
  });

  const remainingBeforeServer = checkDeadline();
  const verifier = base64Url(crypto.randomBytes(32));
  const challenge = base64Url(crypto.createHash("sha256").update(verifier).digest());
  const state = base64Url(crypto.randomBytes(16));

  const authorizeUrl =
    `${authUrl}?response_type=code` +
    `&client_id=${encodeURIComponent(clientId)}` +
    `&redirect_uri=${encodeURIComponent(redirectUri)}` +
    `&state=${state}` +
    `&code_challenge=${challenge}&code_challenge_method=S256` +
    `&scope=${SCOPE}` +
    `&resource=${encodeURIComponent(mcpResource)}`;

  const callbackServer = startCallbackServer(state, {
    port: callbackPort,
    timeoutMs: remainingBeforeServer,
  });
  try {
    await callbackServer.ready;

    log("\nStep 2 of 2: log in to Robinhood and approve.");
    log("(If nothing opens, paste this URL into a browser):\n");
    log(authorizeUrl + "\n");
    openBrowserFn(authorizeUrl, {
      onError: () => {
        log("Could not open a browser automatically. Paste the URL above into a browser.\n");
      },
    });

    const { code, respond } = await callbackServer.callback;
    try {
      const res = await fetchFn(tokenUrl, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          redirect_uri: redirectUri,
          client_id: clientId,
          code_verifier: verifier,
          resource: mcpResource,
        }),
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      });
      if (!res.ok) {
        throw new Error(`Token exchange failed ${res.status}: ${await readTextWithLimit(res)}`);
      }
      const body = await parseJsonResponse(res, "Token exchange");
      if (typeof body.access_token !== "string" || !body.access_token) {
        throw new Error("Token exchange returned no access_token");
      }
      await onTokens({
        accessToken: body.access_token,
        refreshToken: body.refresh_token,
        expiresIn: body.expires_in,
      });
    } catch (err) {
      await respond(
        false,
        `${err instanceof Error ? err.message : err} Return to your terminal for details.`
      );
      throw err;
    }
    await respond(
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

export async function redeem(tokens, options) {
  const {
    apiBase,
    pairingCode,
    confirmSecret,
    fetchFn = fetch,
    postFn = (path, payload, opts) => postNexusTrade(path, payload, { ...opts, apiBase, fetchFn }),
    sleepFn = sleep,
    maxAttempts = REDEEM_MAX_ATTEMPTS,
    retryDelayMs = REDEEM_RETRY_DELAY_MS,
    log = console.log,
  } = options;
  const totalAttempts = Number.isFinite(maxAttempts)
    ? Math.max(1, Math.floor(maxAttempts))
    : REDEEM_MAX_ATTEMPTS;
  const baseDelayMs =
    Number.isFinite(retryDelayMs) && retryDelayMs >= 0 ? retryDelayMs : REDEEM_RETRY_DELAY_MS;
  log("Linking to your NexusTrade account…");
  let lastErr;
  for (let attempt = 1; attempt <= totalAttempts; attempt += 1) {
    try {
      await postFn(
        "/api/livetrading/robinhood/redeem",
        {
          pairingCode,
          confirmSecret,
          accessToken: tokens.accessToken,
          refreshToken: tokens.refreshToken,
          expiresIn: tokens.expiresIn,
        },
        { timeoutMs: FETCH_TIMEOUT_MS }
      );
      return;
    } catch (err) {
      lastErr = err;
      if (!isRetryableRedeemError(err) || attempt >= totalAttempts) {
        break;
      }
      if (attempt === 1) {
        log("Temporary error linking your NexusTrade account; retrying…");
      }
      const delayMs = Math.min(baseDelayMs * 2 ** (attempt - 1), 8_000);
      await sleepFn(delayMs);
    }
  }
  throw new Error(
    `NexusTrade rejected the connection: ${lastErr instanceof Error ? lastErr.message : lastErr}`
  );
}

// ---------------------------------------------------------------------------
// CLI entrypoint
// ---------------------------------------------------------------------------

export async function main(argv = process.argv.slice(2), env = process.env) {
  if (argv.some((arg) => arg === "--api" || arg.startsWith("--api="))) {
    throw new Error(
      "The --api flag was removed. Copy the command from your NexusTrade connect page again."
    );
  }

  const pairingCode = option("--pair", argv);
  if (!pairingCode) {
    throw new Error(
      "Usage: npx nexustrade-robinhood-connect --pair <code from the NexusTrade connect page>\n" +
        "The code is shown on the Robinhood connect page and expires in 10 minutes."
    );
  }

  const registerUrl = trustedUrl(
    "ROBINHOOD_REGISTER_URL",
    "https://agent.robinhood.com/oauth/trading/register",
    "robinhood.com",
    env
  );
  const authUrl = trustedUrl(
    "ROBINHOOD_AUTH_URL",
    "https://robinhood.com/oauth",
    "robinhood.com",
    env
  );
  const tokenUrl = trustedUrl(
    "ROBINHOOD_TOKEN_URL",
    "https://api.robinhood.com/oauth2/token/",
    "robinhood.com",
    env
  );
  const mcpResource = trustedUrl(
    "ROBINHOOD_MCP_URL",
    "https://agent.robinhood.com/mcp/trading",
    "robinhood.com",
    env
  );
  const callbackPort = parseCallbackPort(env.ROBINHOOD_CALLBACK_PORT);
  const apiBase = trustedUrl(
    "NEXUSTRADE_API_URL",
    "https://nexustrade.io",
    "nexustrade.io",
    env
  ).replace(/\/+$/, "");

  const confirmSecret = base64Url(crypto.randomBytes(32));
  const deadline = Date.now() + WAIT_LIMIT_MS;

  const account = await confirmTargetAccount({
    apiBase,
    pairingCode,
    confirmSecret,
    deadline,
    printUrl: argv.includes("--print-url"),
  });
  await confirmInTerminal(account, { deadline });

  await runOAuth(
    (tokens) => redeem(tokens, { apiBase, pairingCode, confirmSecret }),
    {
      registerUrl,
      authUrl,
      tokenUrl,
      mcpResource,
      callbackPort,
      deadline,
    }
  );

  console.log(
    "\nDone! Your Robinhood account is connected to NexusTrade.\n" +
      "Return to the connect page — it should already show you as connected.\n" +
      "From here, NexusTrade refreshes the connection server-side; you only\n" +
      "need this command again if the link ever expires."
  );
}

export function isMainModule(
  entryArg = process.argv[1],
  moduleUrl = import.meta.url,
  platform = process.platform
) {
  if (!entryArg) return false;
  try {
    const realpath = fs.realpathSync.native ?? fs.realpathSync;
    const modulePath = realpath(fileURLToPath(moduleUrl));
    const entryPath = realpath(entryArg);
    return platform === "win32"
      ? modulePath.toLowerCase() === entryPath.toLowerCase()
      : modulePath === entryPath;
  } catch {
    return false;
  }
}

if (isMainModule()) {
  try {
    await main();
  } catch (err) {
    console.error(`\nError: ${err instanceof Error ? err.message : err}`);
    process.exit(1);
  }
}
