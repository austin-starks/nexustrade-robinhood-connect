import assert from "node:assert/strict";
import { execFile as execFileCb } from "node:child_process";
import { EventEmitter } from "node:events";
import * as fs from "node:fs";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { PassThrough } from "node:stream";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import {
  HttpError,
  ResponseFormatError,
  confirmInTerminal,
  confirmTargetAccount,
  escapeHtml,
  getBrowserCommand,
  isAllowedLoopbackHost,
  isMainModule,
  isRetryableRedeemError,
  isTransientError,
  openBrowser,
  option,
  parseCallbackPort,
  parseJsonResponse,
  postNexusTrade,
  readTextWithLimit,
  redeem,
  registerClient,
  runOAuth,
  startCallbackServer,
  timingSafeStringEqual,
  trustedUrl,
  validateBrowserUrl,
} from "../connect.mjs";

const execFileAsync = promisify(execFileCb);
const CONNECT_SCRIPT = fileURLToPath(new URL("../connect.mjs", import.meta.url));

function sendRawHttp(port, rawRequest) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: "127.0.0.1", port }, () => {
      socket.write(rawRequest);
    });
    const chunks = [];
    socket.on("data", (chunk) => chunks.push(chunk));
    socket.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    socket.on("error", reject);
  });
}

describe("trustedUrl", () => {
  it("allows owned HTTPS domains and subdomains", () => {
    assert.equal(
      trustedUrl("NEXUSTRADE_API_URL", "https://nexustrade.io", "nexustrade.io", {}),
      "https://nexustrade.io/"
    );
    assert.equal(
      trustedUrl("NEXUSTRADE_API_URL", "https://nexustrade.io", "nexustrade.io", {
        NEXUSTRADE_API_URL: "https://staging.nexustrade.io/api",
      }),
      "https://staging.nexustrade.io/api"
    );
    assert.equal(
      trustedUrl(
        "ROBINHOOD_REGISTER_URL",
        "https://agent.robinhood.com/oauth/trading/register",
        "robinhood.com",
        {}
      ),
      "https://agent.robinhood.com/oauth/trading/register"
    );
  });

  it("allows loopback http and https", () => {
    assert.equal(
      trustedUrl("NEXUSTRADE_API_URL", "https://nexustrade.io", "nexustrade.io", {
        NEXUSTRADE_API_URL: "http://localhost:3000",
      }),
      "http://localhost:3000/"
    );
    assert.equal(
      trustedUrl("NEXUSTRADE_API_URL", "https://nexustrade.io", "nexustrade.io", {
        NEXUSTRADE_API_URL: "https://localhost:8443/v1",
      }),
      "https://localhost:8443/v1"
    );
    assert.equal(
      trustedUrl("NEXUSTRADE_API_URL", "https://nexustrade.io", "nexustrade.io", {
        NEXUSTRADE_API_URL: "http://127.0.0.1:4000",
      }),
      "http://127.0.0.1:4000/"
    );
    assert.equal(
      trustedUrl("NEXUSTRADE_API_URL", "https://nexustrade.io", "nexustrade.io", {
        NEXUSTRADE_API_URL: "http://[::1]:4000",
      }),
      "http://[::1]:4000/"
    );
  });

  it("rejects non-http(s) loopback schemes including javascript: and ssh:", () => {
    assert.throws(
      () =>
        trustedUrl("NEXUSTRADE_API_URL", "https://nexustrade.io", "nexustrade.io", {
          NEXUSTRADE_API_URL: "javascript://localhost/%0aalert(1)",
        }),
      /Refusing NEXUSTRADE_API_URL/
    );
    assert.throws(
      () =>
        trustedUrl("NEXUSTRADE_API_URL", "https://nexustrade.io", "nexustrade.io", {
          NEXUSTRADE_API_URL: "ssh://localhost/foo",
        }),
      /Refusing NEXUSTRADE_API_URL/
    );
    assert.throws(
      () =>
        trustedUrl("NEXUSTRADE_API_URL", "https://nexustrade.io", "nexustrade.io", {
          NEXUSTRADE_API_URL: "file://localhost/etc/passwd",
        }),
      /Refusing NEXUSTRADE_API_URL/
    );
  });

  it("rejects plain http on non-loopback owned domains", () => {
    assert.throws(
      () =>
        trustedUrl("NEXUSTRADE_API_URL", "https://nexustrade.io", "nexustrade.io", {
          NEXUSTRADE_API_URL: "http://nexustrade.io",
        }),
      /Refusing NEXUSTRADE_API_URL/
    );
  });

  it("rejects command injection payloads in endpoint path like https://nexustrade.io/$(id)", () => {
    assert.throws(
      () =>
        trustedUrl("NEXUSTRADE_API_URL", "https://nexustrade.io", "nexustrade.io", {
          NEXUSTRADE_API_URL: "https://nexustrade.io/$(id)",
        }),
      /Refusing NEXUSTRADE_API_URL/
    );
    assert.throws(
      () =>
        trustedUrl("ROBINHOOD_AUTH_URL", "https://robinhood.com/oauth", "robinhood.com", {
          ROBINHOOD_AUTH_URL: "https://robinhood.com/oauth`whoami`",
        }),
      /Refusing ROBINHOOD_AUTH_URL/
    );
  });

  it("rejects userinfo credentials in URLs", () => {
    assert.throws(
      () =>
        trustedUrl("NEXUSTRADE_API_URL", "https://nexustrade.io", "nexustrade.io", {
          NEXUSTRADE_API_URL: "https://user:pass@nexustrade.io",
        }),
      /credentials/i
    );
    assert.throws(
      () =>
        trustedUrl("NEXUSTRADE_API_URL", "https://nexustrade.io", "nexustrade.io", {
          NEXUSTRADE_API_URL: "http://admin@localhost:3000",
        }),
      /credentials/i
    );
  });

  it("rejects suffix spoofing and unrelated hosts", () => {
    assert.throws(
      () =>
        trustedUrl("NEXUSTRADE_API_URL", "https://nexustrade.io", "nexustrade.io", {
          NEXUSTRADE_API_URL: "https://evil-nexustrade.io",
        }),
      /Refusing NEXUSTRADE_API_URL/
    );
    assert.throws(
      () =>
        trustedUrl("NEXUSTRADE_API_URL", "https://nexustrade.io", "nexustrade.io", {
          NEXUSTRADE_API_URL: "https://nexustrade.io.evil.com",
        }),
      /Refusing NEXUSTRADE_API_URL/
    );
    assert.throws(
      () =>
        trustedUrl("ROBINHOOD_AUTH_URL", "https://robinhood.com/oauth", "robinhood.com", {
          ROBINHOOD_AUTH_URL: "https://notrobinhood.com/oauth",
        }),
      /Refusing ROBINHOOD_AUTH_URL/
    );
  });

  it("rejects control characters, whitespace, query strings, fragments, and bare trailing ? or #", () => {
    assert.throws(
      () =>
        trustedUrl("NEXUSTRADE_API_URL", "https://nexustrade.io", "nexustrade.io", {
          NEXUSTRADE_API_URL: "https://nexustrade.io/\nfoo",
        }),
      /not a valid URL/
    );
    assert.throws(
      () =>
        trustedUrl("NEXUSTRADE_API_URL", "https://nexustrade.io", "nexustrade.io", {
          NEXUSTRADE_API_URL: "https://nexustrade.io/?a=1",
        }),
      /Refusing NEXUSTRADE_API_URL/
    );
    assert.throws(
      () =>
        trustedUrl("NEXUSTRADE_API_URL", "https://nexustrade.io", "nexustrade.io", {
          NEXUSTRADE_API_URL: "https://nexustrade.io/#",
        }),
      /Refusing NEXUSTRADE_API_URL/
    );
    assert.throws(
      () =>
        trustedUrl("ROBINHOOD_AUTH_URL", "https://robinhood.com/oauth", "robinhood.com", {
          ROBINHOOD_AUTH_URL: "https://robinhood.com/oauth?",
        }),
      /Refusing ROBINHOOD_AUTH_URL/
    );
  });
});

describe("openBrowser & URL launcher hardening", () => {
  it("validates http/https URLs and rejects unsafe schemes, whitespace, control chars, and quotes", () => {
    assert.equal(
      validateBrowserUrl("https://nexustrade.io/live-trading/robinhood/pair#code=abc&secret=xyz"),
      "https://nexustrade.io/live-trading/robinhood/pair#code=abc&secret=xyz"
    );
    assert.equal(validateBrowserUrl("http://localhost:3000/test"), "http://localhost:3000/test");

    for (const bad of [
      "javascript:alert(1)",
      "file:///etc/passwd",
      "ssh://localhost/foo",
      "https://nexustrade.io/a b",
      "https://nexustrade.io/a\nb",
      "https://nexustrade.io/a\x00b",
      'https://nexustrade.io/";id;"',
      "https://user:pass@nexustrade.io/",
      "",
    ]) {
      assert.throws(() => validateBrowserUrl(bad), `Expected rejection for: ${bad}`);
    }
  });

  it("selects safe argv-based browser commands per platform without shell", () => {
    const url = "https://robinhood.com/oauth?a=1&b=2#frag";
    assert.deepEqual(getBrowserCommand(url, "darwin"), ["open", [url]]);
    assert.deepEqual(getBrowserCommand(url, "linux"), ["xdg-open", [url]]);
    const [winCmd, winArgs] = getBrowserCommand(url, "win32", {});
    assert.notEqual(winCmd.toLowerCase(), "cmd");
    assert.notEqual(winCmd.toLowerCase(), "cmd.exe");
    assert.equal(winCmd, "C:\\Windows\\System32\\rundll32.exe");
    assert.deepEqual(winArgs, ["url.dll,FileProtocolHandler", url]);

    const [customWinCmd] = getBrowserCommand(url, "win32", { SystemRoot: "D:\\WINNT" });
    assert.equal(customWinCmd, "D:\\WINNT\\System32\\rundll32.exe");
  });

  it("invokes execFile with shell: false and falls back cleanly on launcher error", () => {
    const calls = [];
    const logs = [];
    const url = "https://nexustrade.io/live-trading/robinhood/pair#code=abc&secret=xyz";

    openBrowser(url, {
      platform: "linux",
      execFile: (cmd, args, opts, cb) => {
        calls.push({ cmd, args, opts });
        const fakeChild = new EventEmitter();
        cb(Object.assign(new Error("spawn xdg-open ENOENT"), { code: "ENOENT" }));
        return fakeChild;
      },
      log: (msg) => logs.push(msg),
    });

    assert.equal(calls.length, 1);
    assert.equal(calls[0].cmd, "xdg-open");
    assert.deepEqual(calls[0].args, [url]);
    assert.equal(calls[0].opts.shell, false);
    assert.equal(logs.length, 1);
    assert.match(logs[0], /https:\/\/nexustrade\.io\/live-trading\/robinhood\/pair#code=abc&secret=xyz/);
  });

  it("refuses to invoke execFile when URL fails validation", () => {
    let called = false;
    assert.throws(() =>
      openBrowser("javascript://localhost/%0aalert(1)", {
        execFile: () => {
          called = true;
        },
      })
    );
    assert.equal(called, false);
  });
});

describe("option parsing", () => {
  it("parses valid flag values including = form", () => {
    assert.equal(option("--pair", ["--pair", "eyJabc.def.ghi"]), "eyJabc.def.ghi");
    assert.equal(option("--pair", ["--print-url", "--pair", "abc-123_XYZ"]), "abc-123_XYZ");
    assert.equal(option("--pair", ["--pair=eyJabc.def.ghi"]), "eyJabc.def.ghi");
    assert.equal(option("--pair", ["--print-url"]), undefined);
    assert.equal(option("--pair", []), undefined);
  });

  it("fails clearly when --pair is missing a value or followed by another flag", () => {
    assert.throws(() => option("--pair", ["--pair", "--print-url"]), /Missing value for --pair/);
    assert.throws(() => option("--pair", ["--pair", "-h"]), /Missing value for --pair/);
    assert.throws(() => option("--pair", ["--pair"]), /Missing value for --pair/);
    assert.throws(() => option("--pair", ["--pair", ""]), /Missing value for --pair/);
    assert.throws(() => option("--pair", ["--pair="]), /Missing value for --pair/);
  });
});

describe("parseCallbackPort", () => {
  it("defaults to 3999 and accepts valid integer ports 1..65535", () => {
    assert.equal(parseCallbackPort(undefined), 3999);
    assert.equal(parseCallbackPort(""), 3999);
    assert.equal(parseCallbackPort("1"), 1);
    assert.equal(parseCallbackPort("3999"), 3999);
    assert.equal(parseCallbackPort("65535"), 65535);
    assert.equal(parseCallbackPort(" 8080 "), 8080);
  });

  it("fails loudly on NaN, out-of-range, float, and non-numeric values", () => {
    for (const bad of ["NaN", "abc", "0", "-1", "65536", "99999", "3999.5", "1e3", "0x10", "   "]) {
      assert.throws(() => parseCallbackPort(bad), /ROBINHOOD_CALLBACK_PORT/);
    }
  });
});

describe("escapeHtml & timingSafeStringEqual & Host check", () => {
  it("escapes all HTML special characters", () => {
    assert.equal(
      escapeHtml(`<script>alert("x" & 'y')</script>`),
      "&#60;script&#62;alert(&#34;x&#34; &#38; &#39;y&#39;)&#60;/script&#62;"
    );
  });

  it("compares strings in constant time and handles mismatched lengths safely", () => {
    assert.equal(timingSafeStringEqual("abc123", "abc123"), true);
    assert.equal(timingSafeStringEqual("abc123", "abc124"), false);
    assert.equal(timingSafeStringEqual("abc", "abcdef"), false);
    assert.equal(timingSafeStringEqual(null, "abc"), false);
    assert.equal(timingSafeStringEqual(undefined, "abc"), false);
  });

  it("validates loopback Host headers against bound port", () => {
    assert.equal(isAllowedLoopbackHost("localhost:3999", 3999), true);
    assert.equal(isAllowedLoopbackHost("LOCALHOST:3999", 3999), true);
    assert.equal(isAllowedLoopbackHost("127.0.0.1:3999", 3999), true);
    assert.equal(isAllowedLoopbackHost("[::1]:3999", 3999), true);
    assert.equal(isAllowedLoopbackHost("localhost", 80), true);

    assert.equal(isAllowedLoopbackHost("evil.com:3999", 3999), false);
    assert.equal(isAllowedLoopbackHost("localhost.evil.com:3999", 3999), false);
    assert.equal(isAllowedLoopbackHost("localhost:4000", 3999), false);
    assert.equal(isAllowedLoopbackHost("localhost", 3999), false);
    assert.equal(isAllowedLoopbackHost("", 3999), false);
    assert.equal(isAllowedLoopbackHost(undefined, 3999), false);
  });
});

describe("startCallbackServer hardening", () => {
  it("returns 400 on malformed URI, 405 on non-GET, 403 on wrong Host, 400 on bad state, 404 on wrong path, and 200 on valid callback with security headers", async () => {
    const server = startCallbackServer("expected-state-token", {
      port: 0,
      timeoutMs: 10_000,
      listenIpv6: false,
    });
    const { port } = await server.ready;

    try {
      // 1. Malformed / non-origin-form URI -> 400 (does not crash process)
      const badUriRaw = await sendRawHttp(
        port,
        `GET //[::1 HTTP/1.1\r\nHost: localhost:${port}\r\nConnection: close\r\n\r\n`
      );
      assert.match(badUriRaw, /^HTTP\/1\.1 400 /);
      assert.match(badUriRaw, /Cache-Control: no-store/i);
      assert.match(badUriRaw, /Referrer-Policy: no-referrer/i);
      assert.match(
        badUriRaw,
        /Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'/i
      );

      // 2. Non-GET method -> 405
      const postRes = await fetch(`http://127.0.0.1:${port}/callback?state=expected-state-token&code=abc`, {
        method: "POST",
      });
      assert.equal(postRes.status, 405);
      assert.equal(postRes.headers.get("allow"), "GET");
      assert.equal(postRes.headers.get("cache-control"), "no-store");
      assert.equal(postRes.headers.get("referrer-policy"), "no-referrer");
      assert.equal(
        postRes.headers.get("content-security-policy"),
        "default-src 'none'; style-src 'unsafe-inline'"
      );

      // 3. Wrong Host header (DNS rebinding) -> 403
      const rebindRaw = await sendRawHttp(
        port,
        `GET /callback?state=expected-state-token&code=abc HTTP/1.1\r\nHost: attacker.example:${port}\r\nConnection: close\r\n\r\n`
      );
      assert.match(rebindRaw, /^HTTP\/1\.1 403 /);
      assert.match(rebindRaw, /Cache-Control: no-store/i);

      // 4. Wrong path -> 404
      const notFoundRes = await fetch(`http://127.0.0.1:${port}/other`);
      assert.equal(notFoundRes.status, 404);
      assert.equal(notFoundRes.headers.get("cache-control"), "no-store");

      // 5. Bad state (including wrong length) -> 400 without settling callback
      const badStateRes = await fetch(`http://127.0.0.1:${port}/callback?state=wrong&code=abc`);
      assert.equal(badStateRes.status, 400);
      assert.equal(badStateRes.headers.get("cache-control"), "no-store");

      // 6. Valid callback -> resolves with code and serves hardened HTML response
      const validFetch = fetch(
        `http://127.0.0.1:${port}/callback?state=expected-state-token&code=auth-code-123`
      );
      const { code, respond } = await server.callback;
      assert.equal(code, "auth-code-123");

      // Duplicate request after settlement -> 409
      const dupRes = await fetch(
        `http://127.0.0.1:${port}/callback?state=expected-state-token&code=auth-code-456`
      );
      assert.equal(dupRes.status, 409);

      await respond(true, "Connected <ok>");
      const okRes = await validFetch;
      assert.equal(okRes.status, 200);
      assert.equal(okRes.headers.get("cache-control"), "no-store");
      assert.equal(okRes.headers.get("referrer-policy"), "no-referrer");
      assert.equal(
        okRes.headers.get("content-security-policy"),
        "default-src 'none'; style-src 'unsafe-inline'"
      );
      assert.equal(okRes.headers.get("connection"), "close");
      const html = await okRes.text();
      assert.match(html, /Robinhood connected/);
      assert.match(html, /Connected &#60;ok&#62;/);
    } finally {
      server.close();
    }
  });

  it("rejects absolute-form proxy requests with 400 and handles OAuth error callbacks cleanly", async () => {
    const server = startCallbackServer("state-err-test", {
      port: 0,
      timeoutMs: 10_000,
      listenIpv6: false,
    });
    const { port } = await server.ready;

    try {
      const proxyRaw = await sendRawHttp(
        port,
        `GET http://evil.example/callback?state=state-err-test&code=abc HTTP/1.1\r\nHost: localhost:${port}\r\nConnection: close\r\n\r\n`
      );
      assert.match(proxyRaw, /^HTTP\/1\.1 400 /);
      assert.match(proxyRaw, /Cache-Control: no-store/i);

      const backslashRaw = await sendRawHttp(
        port,
        `GET /\\evil.example/callback?state=state-err-test&code=abc HTTP/1.1\r\nHost: localhost:${port}\r\nConnection: close\r\n\r\n`
      );
      assert.match(backslashRaw, /^HTTP\/1\.1 400 /);
      assert.match(backslashRaw, /Cache-Control: no-store/i);

      const errCallbackPromise = server.callback.then(
        () => {
          throw new Error("Expected callback rejection");
        },
        (err) => err
      );
      const errRes = await fetch(
        `http://127.0.0.1:${port}/callback?state=state-err-test&error=access_denied&error_description=User+%3Cdenied%3E`
      );
      assert.equal(errRes.status, 200);
      assert.equal(errRes.headers.get("cache-control"), "no-store");
      const errHtml = await errRes.text();
      assert.match(errHtml, /Connection failed/);
      assert.match(errHtml, /User &#60;denied&#62;/);

      const err = await errCallbackPromise;
      assert.match(err.message, /Robinhood authorization failed: User <denied>/);
    } finally {
      server.close();
    }
  });

  it("rejects on timeout and tears down cleanly on close()", async () => {
    const server = startCallbackServer("state-timeout", {
      port: 0,
      timeoutMs: 30,
      listenIpv6: false,
    });
    await server.ready;
    try {
      await assert.rejects(() => server.callback, /Timed out waiting for Robinhood approval/);
    } finally {
      server.close();
    }
  });

  it("does not trigger UnhandledPromiseRejection if timeout fires before awaiting callback", async () => {
    const unhandled = [];
    const onUnhandled = (reason) => unhandled.push(reason);
    process.on("unhandledRejection", onUnhandled);

    const server = startCallbackServer("state-early-timeout", {
      port: 0,
      timeoutMs: 15,
      listenIpv6: false,
    });
    try {
      await server.ready;
      await new Promise((resolve) => setTimeout(resolve, 60));
      assert.equal(unhandled.length, 0);
      await assert.rejects(() => server.callback, /Timed out waiting for Robinhood approval/);
    } finally {
      server.close();
      process.off("unhandledRejection", onUnhandled);
    }
  });

  it("skips starting timeout timer and IPv6 listener when close() is called before ready", async () => {
    const server = startCallbackServer("state-early-close", {
      port: 0,
      timeoutMs: 25,
      listenIpv6: true,
    });
    server.close();
    await server.ready;
    await new Promise((resolve) => setTimeout(resolve, 50));
  });

  it("ignores EADDRNOTAVAIL, EAFNOSUPPORT, and EPROTONOSUPPORT on ::1 while keeping 127.0.0.1 open", async () => {
    for (const code of ["EADDRNOTAVAIL", "EAFNOSUPPORT", "EPROTONOSUPPORT"]) {
      const events = [];
      let ipv4Closed = false;
      const createFakeServer = () => {
        const srv = new EventEmitter();
        srv.listen = (port, host, cb) => {
          events.push({ host, port });
          if (host === "127.0.0.1") {
            srv.address = () => ({ port: port || 43210 });
            queueMicrotask(() => cb());
          } else {
            queueMicrotask(() => {
              srv.emit("error", Object.assign(new Error(`listen ${code} ::1`), { code }));
            });
          }
          return srv;
        };
        srv.close = (cb) => {
          ipv4Closed = true;
          cb?.();
        };
        srv.closeAllConnections = () => {};
        return srv;
      };

      const server = startCallbackServer("state-ipv6-unavail", {
        port: 0,
        timeoutMs: 10_000,
        listenIpv6: true,
        createServer: createFakeServer,
      });
      const { port } = await server.ready;
      assert.equal(port, 43210);
      assert.equal(ipv4Closed, false);
      assert.deepEqual(events, [
        { host: "127.0.0.1", port: 0 },
        { host: "::1", port: 43210 },
      ]);
      server.close();
      assert.equal(ipv4Closed, true);
    }
  });

  it("closes 127.0.0.1 listener and fails closed when ::1 returns EADDRINUSE or EACCES", async () => {
    for (const [code, expectedPattern] of [
      ["EADDRINUSE", /\[::1\]:3999.*already listening/i],
      ["EACCES", /\[::1\]:3999.*Permission denied/i],
    ]) {
      let ipv4Closed = false;
      let ipv4ClosedConnections = false;
      const createFakeServer = () => {
        const srv = new EventEmitter();
        srv.listen = (port, host, cb) => {
          if (host === "127.0.0.1") {
            srv.address = () => ({ port });
            queueMicrotask(() => cb());
          } else {
            queueMicrotask(() => {
              srv.emit("error", Object.assign(new Error(`listen ${code} ::1:${port}`), { code }));
            });
          }
          return srv;
        };
        srv.close = (cb) => {
          ipv4Closed = true;
          cb?.();
        };
        srv.closeAllConnections = () => {
          ipv4ClosedConnections = true;
        };
        return srv;
      };

      const server = startCallbackServer("state-ipv6-collision", {
        port: 3999,
        timeoutMs: 10_000,
        listenIpv6: true,
        createServer: createFakeServer,
      });

      await assert.rejects(() => server.ready, expectedPattern);
      assert.equal(ipv4Closed, true);
      assert.equal(ipv4ClosedConnections, true);
      server.close();
    }
  });

  it("awaits in-flight IPv4 server.close callback when close() races with ::1 error", async () => {
    let finishIpv4Close = null;
    let ipv4CloseFinished = false;
    let triggerIpv6Error = null;
    let readySettled = false;

    const createFakeServer = () => {
      const srv = new EventEmitter();
      srv.listen = (port, host, cb) => {
        if (host === "127.0.0.1") {
          srv.address = () => ({ port });
          queueMicrotask(() => cb());
        } else {
          triggerIpv6Error = () => {
            srv.emit("error", Object.assign(new Error(`listen EADDRINUSE ::1:${port}`), { code: "EADDRINUSE" }));
          };
        }
        return srv;
      };
      srv.close = (cb) => {
        finishIpv4Close = () => {
          ipv4CloseFinished = true;
          cb?.();
        };
      };
      srv.closeAllConnections = () => {};
      return srv;
    };

    const server = startCallbackServer("state-close-race", {
      port: 3999,
      timeoutMs: 10_000,
      listenIpv6: true,
      createServer: createFakeServer,
    });

    const readyOutcome = server.ready.then(
      () => {
        readySettled = true;
        throw new Error("Expected ready to reject");
      },
      (err) => {
        readySettled = true;
        return err;
      }
    );

    // Wait until ::1 listen has started (so 127.0.0.1 is already in `servers`)
    while (!triggerIpv6Error) {
      await new Promise((resolve) => setTimeout(resolve, 1));
    }

    // Concurrent close() drains `servers` and starts async IPv4 close
    server.close();
    assert.ok(finishIpv4Close, "Expected IPv4 server.close to be invoked");

    // Now ::1 fails while IPv4 close is still in flight
    triggerIpv6Error();
    await new Promise((resolve) => setTimeout(resolve, 15));
    assert.equal(readySettled, false, "ready must wait for in-flight IPv4 server.close callback");
    assert.equal(ipv4CloseFinished, false);

    // Completing IPv4 close should allow ready to reject cleanly
    finishIpv4Close();
    const err = await readyOutcome;
    assert.equal(ipv4CloseFinished, true);
    assert.match(err.message, /\[::1\]:3999.*already listening/i);
  });

  it("fails closed on real ::1 port collision and releases 127.0.0.1", async (t) => {
    const squatter = net.createServer();
    let occupiedPort = null;
    try {
      await new Promise((resolve, reject) => {
        squatter.once("error", reject);
        squatter.listen(0, "::1", () => {
          occupiedPort = squatter.address().port;
          resolve();
        });
      });
    } catch (err) {
      if (err && (err.code === "EADDRNOTAVAIL" || err.code === "EAFNOSUPPORT")) {
        t.skip("IPv6 loopback ::1 is unavailable on this host");
        return;
      }
      throw err;
    }

    try {
      const server = startCallbackServer("state-real-ipv6-collision", {
        port: occupiedPort,
        timeoutMs: 10_000,
        listenIpv6: true,
      });
      await assert.rejects(
        () => server.ready,
        new RegExp(`\\[::1\\]:${occupiedPort}.*already listening`, "i")
      );

      // Verify 127.0.0.1 was released cleanly by binding to it immediately
      const verifier = net.createServer();
      await new Promise((resolve, reject) => {
        verifier.once("error", reject);
        verifier.listen(occupiedPort, "127.0.0.1", resolve);
      });
      await new Promise((resolve) => verifier.close(resolve));
    } finally {
      await new Promise((resolve) => squatter.close(resolve));
    }
  });
});

describe("confirmTargetAccount retries & shared deadline", () => {
  it("does not print duplicate --print-url hint when openBrowser fails synchronously", async () => {
    const logs = [];
    const account = await confirmTargetAccount({
      apiBase: "https://nexustrade.io",
      pairingCode: "pair-123",
      confirmSecret: "secret-123",
      deadline: Date.now() + 30_000,
      pollIntervalMs: 1,
      printUrl: false,
      openBrowserFn: (_url, opts) => {
        opts.onError(new Error("spawn failed"));
      },
      sleepFn: async () => {},
      log: (msg) => logs.push(msg),
      postFn: async () => ({ confirmed: true, account: "alice@example.com" }),
    });
    assert.equal(account, "alice@example.com");
    assert.ok(logs.some((line) => line.includes("Could not open a browser automatically.")));
    assert.equal(
      logs.some((line) => line.includes("run the command again with --print-url")),
      false
    );
  });

  it("retries transient network and 5xx errors and succeeds once confirmed", async () => {
    let attempts = 0;
    const account = await confirmTargetAccount({
      apiBase: "https://nexustrade.io",
      pairingCode: "pair-123",
      confirmSecret: "secret-123",
      deadline: Date.now() + 30_000,
      pollIntervalMs: 1,
      openBrowserFn: () => {},
      sleepFn: async () => {},
      log: () => {},
      postFn: async () => {
        attempts += 1;
        if (attempts === 1) throw new TypeError("fetch failed");
        if (attempts === 2) throw new HttpError("Bad Gateway", 502);
        if (attempts === 3) return { confirmed: false };
        return { confirmed: true, account: "alice@example.com" };
      },
    });
    assert.equal(account, "alice@example.com");
    assert.equal(attempts, 4);
  });

  it("does not retry fatal 4xx errors", async () => {
    let attempts = 0;
    await assert.rejects(
      () =>
        confirmTargetAccount({
          apiBase: "https://nexustrade.io",
          pairingCode: "pair-123",
          confirmSecret: "secret-123",
          deadline: Date.now() + 30_000,
          pollIntervalMs: 1,
          openBrowserFn: () => {},
          sleepFn: async () => {},
          log: () => {},
          postFn: async () => {
            attempts += 1;
            throw new HttpError("Pairing code expired", 410);
          },
        }),
      /Pairing code expired/
    );
    assert.equal(attempts, 1);
  });

  it("aborts immediately when status.refused is true", async () => {
    let attempts = 0;
    await assert.rejects(
      () =>
        confirmTargetAccount({
          apiBase: "https://nexustrade.io",
          pairingCode: "pair-123",
          confirmSecret: "secret-123",
          deadline: Date.now() + 30_000,
          pollIntervalMs: 1,
          openBrowserFn: () => {},
          sleepFn: async () => {},
          log: () => {},
          postFn: async () => {
            attempts += 1;
            return { refused: true };
          },
        }),
      /different NexusTrade account/
    );
    assert.equal(attempts, 1);
  });

  it("rejects empty status.account even when confirmed is true", async () => {
    let attempts = 0;
    await assert.rejects(
      () =>
        confirmTargetAccount({
          apiBase: "https://nexustrade.io",
          pairingCode: "pair-123",
          confirmSecret: "secret-123",
          deadline: Date.now() + 30_000,
          pollIntervalMs: 1,
          openBrowserFn: () => {},
          sleepFn: async () => {},
          log: () => {},
          postFn: async () => {
            attempts += 1;
            return { confirmed: true, account: "   " };
          },
        }),
      /without identifying the target account/
    );
    assert.equal(attempts, 1);
  });

  it("classifies transient vs fatal errors accurately", () => {
    assert.equal(isTransientError(new HttpError("err", 500)), true);
    assert.equal(isTransientError(new HttpError("err", 503)), true);
    assert.equal(isTransientError(new HttpError("err", 429)), true);
    assert.equal(isTransientError(new HttpError("err", 408)), true);
    assert.equal(isTransientError(new HttpError("err", 400)), false);
    assert.equal(isTransientError(new HttpError("err", 404)), false);
    assert.equal(isTransientError(new ResponseFormatError("invalid json", 200)), false);
    assert.equal(isTransientError(new TypeError("fetch failed")), true);
    assert.equal(isTransientError(new DOMException("timeout", "TimeoutError")), true);
  });

  it("fails on attempt 1 without retrying when HTTP 200 returns invalid, non-object, or oversized JSON", async () => {
    const cases = [
      {
        label: "invalid JSON",
        res: () => new Response("<html>maintenance</html>", { status: 200 }),
        pattern: /NexusTrade returned invalid JSON \(HTTP 200\)/,
      },
      {
        label: "non-object JSON",
        res: () => new Response("[]", { status: 200 }),
        pattern: /NexusTrade returned an unexpected JSON response \(HTTP 200\)/,
      },
      {
        label: "oversized body",
        res: () => new Response("a".repeat(1024 * 1024 + 16), { status: 200 }),
        pattern: /NexusTrade response exceeded \d+ bytes \(HTTP 200\)/,
      },
    ];

    for (const tc of cases) {
      let attempts = 0;
      const sleeps = [];
      await assert.rejects(
        () =>
          confirmTargetAccount({
            apiBase: "https://nexustrade.io",
            pairingCode: "pair-123",
            confirmSecret: "secret-123",
            deadline: Date.now() + 30_000,
            pollIntervalMs: 1,
            openBrowserFn: () => {},
            sleepFn: async (ms) => sleeps.push(ms),
            log: () => {},
            postFn: (reqPath, payload, opts) => {
              attempts += 1;
              return postNexusTrade(reqPath, payload, {
                ...opts,
                apiBase: "https://nexustrade.io",
                fetchFn: async () => tc.res(),
              });
            },
          }),
        (err) => {
          assert.ok(err instanceof ResponseFormatError, `Expected ResponseFormatError for ${tc.label}`);
          assert.equal(err.status, 200);
          assert.match(err.message, tc.pattern);
          return true;
        }
      );
      assert.equal(attempts, 1, `confirmTargetAccount retried on HTTP 200 ${tc.label}`);
      assert.deepEqual(sleeps, [], `confirmTargetAccount slept on HTTP 200 ${tc.label}`);
    }
  });

  it("enforces shared deadline in runOAuth when pairing window already expired", async () => {
    await assert.rejects(
      () =>
        runOAuth(async () => {}, {
          deadline: Date.now() - 10,
          registerUrl: "https://agent.robinhood.com/oauth/trading/register",
          authUrl: "https://robinhood.com/oauth",
          tokenUrl: "https://api.robinhood.com/oauth2/token/",
          mcpResource: "https://agent.robinhood.com/mcp/trading",
          callbackPort: 0,
        }),
      /expired/i
    );
  });
});

describe("confirmInTerminal", () => {
  it("rejects empty or invalid account names", async () => {
    const input = new PassThrough();
    input.isTTY = true;
    const output = new PassThrough();

    await assert.rejects(() => confirmInTerminal("", { input, output }), /account/i);
    await assert.rejects(() => confirmInTerminal("   ", { input, output }), /account/i);
    await assert.rejects(() => confirmInTerminal(undefined, { input, output }), /account/i);
    await assert.rejects(() => confirmInTerminal("alice\x1b[31m", { input, output }), /account/i);
  });

  it("fails safely when stdin is not a TTY", async () => {
    const input = new PassThrough();
    input.isTTY = false;
    const output = new PassThrough();

    await assert.rejects(
      () => confirmInTerminal("alice@example.com", { input, output }),
      /Interactive terminal required/
    );
  });

  it("accepts 'yes' on TTY and cancels on anything else or EOF", async () => {
    const inputYes = new PassThrough();
    inputYes.isTTY = true;
    const outputYes = new PassThrough();
    const yesPromise = confirmInTerminal("alice@example.com", { input: inputYes, output: outputYes });
    inputYes.end("yes\n");
    await yesPromise;

    const inputNo = new PassThrough();
    inputNo.isTTY = true;
    const outputNo = new PassThrough();
    const noPromise = confirmInTerminal("alice@example.com", { input: inputNo, output: outputNo });
    inputNo.end("no\n");
    await assert.rejects(() => noPromise, /Cancelled/);

    const inputEof = new PassThrough();
    inputEof.isTTY = true;
    const outputEof = new PassThrough();
    const eofPromise = confirmInTerminal("alice@example.com", { input: inputEof, output: outputEof });
    inputEof.end();
    await assert.rejects(() => eofPromise, /Cancelled/);
  });

  it("rejects immediately when deadline has already expired", async () => {
    const input = new PassThrough();
    input.isTTY = true;
    const output = new PassThrough();
    const chunks = [];
    output.on("data", (c) => chunks.push(c));

    await assert.rejects(
      () => confirmInTerminal("alice@example.com", { input, output, deadline: Date.now() - 10 }),
      /expired/i
    );
    assert.equal(Buffer.concat(chunks).toString("utf8"), "");
  });

  it("times out cleanly when user pauses at the TTY prompt past deadline", async () => {
    const input = new PassThrough();
    input.isTTY = true;
    const output = new PassThrough();

    const start = Date.now();
    await assert.rejects(
      () => confirmInTerminal("alice@example.com", { input, output, deadline: Date.now() + 40 }),
      /Pairing code expired while waiting for terminal confirmation/
    );
    assert.ok(Date.now() - start < 2_000, "Expected prompt timeout to resolve promptly");
  });

  it("accepts 'yes' when entered before deadline and rejects invalid deadlines", async () => {
    const input = new PassThrough();
    input.isTTY = true;
    const output = new PassThrough();
    const promise = confirmInTerminal("alice@example.com", {
      input,
      output,
      deadline: Date.now() + 5_000,
    });
    input.end("yes\n");
    await promise;

    await assert.rejects(
      () => confirmInTerminal("alice@example.com", { input: Object.assign(new PassThrough(), { isTTY: true }), output, deadline: Number.NaN }),
      /Invalid deadline/
    );
  });
});

describe("redeem bounded transient retries", () => {
  const sampleTokens = { accessToken: "at-1", refreshToken: "rt-1", expiresIn: 3600 };

  it("classifies 5xx and network/timeout errors as retryable and all 4xx as fatal", () => {
    assert.equal(isRetryableRedeemError(new HttpError("err", 500)), true);
    assert.equal(isRetryableRedeemError(new HttpError("err", 502)), true);
    assert.equal(isRetryableRedeemError(new HttpError("err", 503)), true);
    assert.equal(isRetryableRedeemError(new ResponseFormatError("invalid json", 200)), false);
    assert.equal(isRetryableRedeemError(new TypeError("fetch failed")), true);
    assert.equal(isRetryableRedeemError(new DOMException("timeout", "TimeoutError")), true);

    for (const status of [400, 401, 403, 404, 408, 409, 410, 422, 429]) {
      assert.equal(
        isRetryableRedeemError(new HttpError("client error", status)),
        false,
        `Expected HTTP ${status} not to be retried in redeem()`
      );
    }
  });

  it("retries transient 5xx and network errors with exponential backoff and succeeds", async () => {
    let attempts = 0;
    const sleeps = [];
    const logs = [];
    await redeem(sampleTokens, {
      apiBase: "https://nexustrade.io",
      pairingCode: "pair-1",
      confirmSecret: "sec-1",
      retryDelayMs: 500,
      maxAttempts: 4,
      sleepFn: async (ms) => sleeps.push(ms),
      log: (msg) => logs.push(msg),
      postFn: async () => {
        attempts += 1;
        if (attempts === 1) throw new HttpError("Bad Gateway", 502);
        if (attempts === 2) throw new TypeError("fetch failed");
        if (attempts === 3) throw new DOMException("timeout", "TimeoutError");
        return { ok: true };
      },
    });
    assert.equal(attempts, 4);
    assert.deepEqual(sleeps, [500, 1000, 2000]);
    assert.equal(
      logs.filter((line) => line.includes("retrying")).length,
      1
    );
  });

  it("stops after maxAttempts on persistent 5xx and wraps error", async () => {
    let attempts = 0;
    const sleeps = [];
    await assert.rejects(
      () =>
        redeem(sampleTokens, {
          apiBase: "https://nexustrade.io",
          pairingCode: "pair-1",
          confirmSecret: "sec-1",
          retryDelayMs: 250,
          maxAttempts: 3,
          sleepFn: async (ms) => sleeps.push(ms),
          log: () => {},
          postFn: async () => {
            attempts += 1;
            throw new HttpError("Service Unavailable", 503);
          },
        }),
      /NexusTrade rejected the connection: Service Unavailable/
    );
    assert.equal(attempts, 3);
    assert.deepEqual(sleeps, [250, 500]);
  });

  it("never retries 4xx responses (400, 401, 404, 408, 409, 410, 429)", async () => {
    for (const status of [400, 401, 404, 408, 409, 410, 429]) {
      let attempts = 0;
      const sleeps = [];
      await assert.rejects(
        () =>
          redeem(sampleTokens, {
            apiBase: "https://nexustrade.io",
            pairingCode: "pair-1",
            confirmSecret: "sec-1",
            retryDelayMs: 100,
            maxAttempts: 4,
            sleepFn: async (ms) => sleeps.push(ms),
            log: () => {},
            postFn: async () => {
              attempts += 1;
              throw new HttpError(`HTTP ${status} rejected`, status);
            },
          }),
        new RegExp(`NexusTrade rejected the connection: HTTP ${status} rejected`)
      );
      assert.equal(attempts, 1, `Expected 1 attempt for HTTP ${status}`);
      assert.deepEqual(sleeps, [], `Expected no backoff sleep for HTTP ${status}`);
    }
  });

  it("never retries HTTP 200 malformed, non-object, or oversized responses in redeem()", async () => {
    const cases = [
      {
        label: "invalid JSON",
        res: () => new Response("<html>proxy</html>", { status: 200 }),
        pattern: /NexusTrade rejected the connection: NexusTrade returned invalid JSON \(HTTP 200\)/,
      },
      {
        label: "non-object JSON",
        res: () => new Response("null", { status: 200 }),
        pattern: /NexusTrade rejected the connection: NexusTrade returned an unexpected JSON response \(HTTP 200\)/,
      },
      {
        label: "oversized body",
        res: () => new Response("b".repeat(1024 * 1024 + 16), { status: 200 }),
        pattern: /NexusTrade rejected the connection: NexusTrade response exceeded \d+ bytes \(HTTP 200\)/,
      },
    ];

    for (const tc of cases) {
      let attempts = 0;
      const sleeps = [];
      await assert.rejects(
        () =>
          redeem(sampleTokens, {
            apiBase: "https://nexustrade.io",
            pairingCode: "pair-1",
            confirmSecret: "sec-1",
            retryDelayMs: 100,
            maxAttempts: 4,
            sleepFn: async (ms) => sleeps.push(ms),
            log: () => {},
            fetchFn: async () => {
              attempts += 1;
              return tc.res();
            },
          }),
        tc.pattern
      );
      assert.equal(attempts, 1, `redeem() retried on HTTP 200 ${tc.label}`);
      assert.deepEqual(sleeps, [], `redeem() slept on HTTP 200 ${tc.label}`);
    }
  });
});

describe("upstream response size caps and malformed JSON handling", () => {
  it("readTextWithLimit caps streamed bytes and cancels upstream stream early", async () => {
    let chunksPulled = 0;
    let cancelled = false;
    const stream = new ReadableStream({
      pull(controller) {
        chunksPulled += 1;
        if (chunksPulled > 20) {
          controller.close();
          return;
        }
        controller.enqueue(new Uint8Array(4096).fill(65)); // 4 KB of 'A'
      },
      cancel() {
        cancelled = true;
      },
    });
    const res = new Response(stream, { status: 502 });
    const text = await readTextWithLimit(res, 8192);
    assert.equal(cancelled, true);
    assert.ok(chunksPulled <= 3, `Expected stream to stop early, pulled ${chunksPulled} chunks`);
    assert.ok(text.endsWith("… [truncated]"));
    assert.equal(text.slice(0, -("… [truncated]".length)), "A".repeat(8192));
  });

  it("caps oversized error responses in registerClient and wraps malformed JSON", async () => {
    const hugeError = "X".repeat(64 * 1024);
    await assert.rejects(
      () =>
        registerClient({
          registerUrl: "https://agent.robinhood.com/oauth/trading/register",
          redirectUris: ["http://localhost:3999/callback"],
          fetchFn: async () => new Response(hugeError, { status: 502 }),
        }),
      (err) => {
        assert.match(err.message, /^Registration failed 502: X+… \[truncated\]$/);
        assert.ok(err.message.length < 9 * 1024, `Error too large: ${err.message.length}`);
        return true;
      }
    );

    await assert.rejects(
      () =>
        registerClient({
          registerUrl: "https://agent.robinhood.com/oauth/trading/register",
          redirectUris: ["http://localhost:3999/callback"],
          fetchFn: async () => new Response("<html><body>Bad Gateway</body></html>", { status: 200 }),
        }),
      /Registration returned invalid JSON \(HTTP 200\)/
    );

    await assert.rejects(
      () =>
        registerClient({
          registerUrl: "https://agent.robinhood.com/oauth/trading/register",
          redirectUris: ["http://localhost:3999/callback"],
          fetchFn: async () => new Response("null", { status: 200 }),
        }),
      /Registration returned an unexpected JSON response \(HTTP 200\)/
    );
  });

  it("caps oversized error responses and wraps malformed JSON in runOAuth token exchange without leaking body", async () => {
    const runTokenFailure = async (tokenResponse) => {
      const probe = net.createServer();
      await new Promise((resolve) => probe.listen(0, "127.0.0.1", resolve));
      const freePort = probe.address().port;
      await new Promise((resolve) => probe.close(resolve));

      let browserResPromise = null;
      const fakeFetch = async (url) => {
        if (url.endsWith("/register")) {
          return new Response(JSON.stringify({ client_id: "client-xyz" }), { status: 200 });
        }
        if (url.endsWith("/token/")) {
          return tokenResponse();
        }
        throw new Error(`Unexpected fetch URL: ${url}`);
      };

      let caught;
      try {
        await runOAuth(async () => {}, {
          registerUrl: "https://agent.robinhood.com/oauth/trading/register",
          authUrl: "https://robinhood.com/oauth",
          tokenUrl: "https://api.robinhood.com/oauth2/token/",
          mcpResource: "https://agent.robinhood.com/mcp/trading",
          callbackPort: freePort,
          deadline: Date.now() + 30_000,
          fetchFn: fakeFetch,
          log: () => {},
          openBrowserFn: (authorizeUrl) => {
            const state = new URL(authorizeUrl).searchParams.get("state");
            browserResPromise = fetch(
              `http://127.0.0.1:${freePort}/callback?state=${encodeURIComponent(state)}&code=rh-code`
            );
          },
        });
      } catch (err) {
        caught = err;
      }
      if (browserResPromise) {
        const browserRes = await browserResPromise;
        await browserRes.text();
      }
      return caught;
    };

    const bigErr = await runTokenFailure(() => new Response("E".repeat(64 * 1024), { status: 500 }));
    assert.ok(bigErr instanceof Error);
    assert.match(bigErr.message, /^Token exchange failed 500: E+… \[truncated\]$/);
    assert.ok(bigErr.message.length < 9 * 1024);

    const malformedErr = await runTokenFailure(
      () => new Response('{"access_token":"secret-do-not-leak', { status: 200 })
    );
    assert.ok(malformedErr instanceof Error);
    assert.match(malformedErr.message, /Token exchange returned invalid JSON \(HTTP 200\)/);
    assert.equal(malformedErr.message.includes("secret-do-not-leak"), false);

    const nullErr = await runTokenFailure(() => new Response("[]", { status: 200 }));
    assert.ok(nullErr instanceof Error);
    assert.match(nullErr.message, /Token exchange returned an unexpected JSON response \(HTTP 200\)/);
  });

  it("caps error body reads and rejects malformed 200 JSON in postNexusTrade while allowing empty 200", async () => {
    await assert.rejects(
      () =>
        postNexusTrade("/test", {}, {
          apiBase: "https://nexustrade.io",
          fetchFn: async () => new Response("Z".repeat(64 * 1024), { status: 502 }),
        }),
      (err) => {
        assert.ok(err instanceof HttpError);
        assert.equal(err.status, 502);
        assert.ok(err.message.endsWith("… [truncated]"));
        assert.ok(err.message.length < 9 * 1024);
        return true;
      }
    );

    await assert.rejects(
      () =>
        postNexusTrade("/test", {}, {
          apiBase: "https://nexustrade.io",
          fetchFn: async () => new Response("<html>maintenance</html>", { status: 200 }),
        }),
      (err) => {
        assert.ok(err instanceof ResponseFormatError);
        assert.equal(err.status, 200);
        assert.match(err.message, /NexusTrade returned invalid JSON \(HTTP 200\)/);
        return true;
      }
    );

    const emptyOk = await postNexusTrade("/test", {}, {
      apiBase: "https://nexustrade.io",
      fetchFn: async () => new Response("", { status: 200 }),
    });
    assert.deepEqual(emptyOk, {});

    await assert.rejects(
      () => parseJsonResponse(new Response("not-json", { status: 200 }), "Test"),
      (err) => {
        assert.ok(err instanceof ResponseFormatError);
        assert.equal(err.status, 200);
        assert.match(err.message, /Test returned invalid JSON \(HTTP 200\)/);
        return true;
      }
    );
  });
});

describe("fetch AbortSignal.timeout & runOAuth end-to-end", () => {
  it("passes AbortSignal to fetch in postNexusTrade and registerClient", async () => {
    const signals = [];
    const fakeFetch = async (_url, init) => {
      signals.push(init.signal);
      return new Response(JSON.stringify({ ok: true, client_id: "cid-1" }), { status: 200 });
    };

    await postNexusTrade("/test", { a: 1 }, { apiBase: "https://nexustrade.io", fetchFn: fakeFetch });
    await registerClient({
      registerUrl: "https://agent.robinhood.com/oauth/trading/register",
      redirectUris: ["http://localhost:3999/callback"],
      fetchFn: fakeFetch,
    });

    assert.equal(signals.length, 2);
    assert.ok(signals[0] instanceof AbortSignal);
    assert.ok(signals[1] instanceof AbortSignal);
  });

  it("completes runOAuth with AbortSignal on register + token exchange and serves hardened HTML", async () => {
    // Pick a free ephemeral port first so redirectUri matches callbackServer
    const probe = net.createServer();
    await new Promise((resolve) => probe.listen(0, "127.0.0.1", resolve));
    const freePort = probe.address().port;
    await new Promise((resolve) => probe.close(resolve));

    const fetchCalls = [];
    let receivedTokens = null;
    let callbackResponsePromise = null;

    const fakeFetch = async (url, init) => {
      fetchCalls.push({ url, signal: init.signal });
      if (url.endsWith("/register")) {
        return new Response(JSON.stringify({ client_id: "client-xyz" }), { status: 200 });
      }
      if (url.endsWith("/token/")) {
        return new Response(
          JSON.stringify({ access_token: "at-1", refresh_token: "rt-1", expires_in: 3600 }),
          { status: 200 }
        );
      }
      throw new Error(`Unexpected fetch URL: ${url}`);
    };

    await runOAuth(
      async (tokens) => {
        receivedTokens = tokens;
      },
      {
        registerUrl: "https://agent.robinhood.com/oauth/trading/register",
        authUrl: "https://robinhood.com/oauth",
        tokenUrl: "https://api.robinhood.com/oauth2/token/",
        mcpResource: "https://agent.robinhood.com/mcp/trading",
        callbackPort: freePort,
        deadline: Date.now() + 30_000,
        fetchFn: fakeFetch,
        log: () => {},
        openBrowserFn: (authorizeUrl) => {
          const parsed = new URL(authorizeUrl);
          const state = parsed.searchParams.get("state");
          callbackResponsePromise = fetch(
            `http://127.0.0.1:${freePort}/callback?state=${encodeURIComponent(state)}&code=rh-code-99`
          );
        },
      }
    );

    assert.equal(fetchCalls.length, 2);
    assert.ok(fetchCalls[0].signal instanceof AbortSignal);
    assert.ok(fetchCalls[1].signal instanceof AbortSignal);
    assert.deepEqual(receivedTokens, {
      accessToken: "at-1",
      refreshToken: "rt-1",
      expiresIn: 3600,
    });

    const browserRes = await callbackResponsePromise;
    assert.equal(browserRes.status, 200);
    assert.equal(browserRes.headers.get("cache-control"), "no-store");
    assert.equal(browserRes.headers.get("referrer-policy"), "no-referrer");
    assert.match(await browserRes.text(), /Robinhood connected/);
  });

  it("does not print authorizeUrl twice when openBrowser fails in runOAuth", async () => {
    const probe = net.createServer();
    await new Promise((resolve) => probe.listen(0, "127.0.0.1", resolve));
    const freePort = probe.address().port;
    await new Promise((resolve) => probe.close(resolve));

    const logs = [];
    let capturedAuthUrl = null;
    let callbackResponsePromise = null;

    const fakeFetch = async (url) => {
      if (url.endsWith("/register")) {
        return new Response(JSON.stringify({ client_id: "client-xyz" }), { status: 200 });
      }
      if (url.endsWith("/token/")) {
        return new Response(
          JSON.stringify({ access_token: "at-1", refresh_token: "rt-1", expires_in: 3600 }),
          { status: 200 }
        );
      }
      throw new Error(`Unexpected fetch URL: ${url}`);
    };

    await runOAuth(async () => {}, {
      registerUrl: "https://agent.robinhood.com/oauth/trading/register",
      authUrl: "https://robinhood.com/oauth",
      tokenUrl: "https://api.robinhood.com/oauth2/token/",
      mcpResource: "https://agent.robinhood.com/mcp/trading",
      callbackPort: freePort,
      deadline: Date.now() + 30_000,
      fetchFn: fakeFetch,
      log: (msg) => logs.push(msg),
      openBrowserFn: (authorizeUrl, opts) => {
        capturedAuthUrl = authorizeUrl;
        // Exercise the real openBrowser error-handling path with a failing execFile
        openBrowser(authorizeUrl, {
          ...opts,
          platform: "linux",
          log: (msg) => logs.push(msg),
          execFile: (_cmd, _args, _execOpts, cb) => {
            cb(Object.assign(new Error("spawn xdg-open ENOENT"), { code: "ENOENT" }));
            return new EventEmitter();
          },
        });
        const state = new URL(authorizeUrl).searchParams.get("state");
        callbackResponsePromise = fetch(
          `http://127.0.0.1:${freePort}/callback?state=${encodeURIComponent(state)}&code=rh-code-99`
        );
      },
    });

    const browserRes = await callbackResponsePromise;
    assert.equal(browserRes.status, 200);
    await browserRes.text();

    assert.ok(capturedAuthUrl);
    const occurrences = logs.filter((line) => line.includes(capturedAuthUrl)).length;
    assert.equal(occurrences, 1, `Expected authorizeUrl once in logs, got ${occurrences}`);
    assert.ok(logs.some((line) => line.includes("Could not open a browser automatically")));
  });
});

describe("CLI entrypoint validation", () => {
  const runCli = async (cliArgs, extraEnv = {}) => {
    try {
      await execFileAsync(process.execPath, [CONNECT_SCRIPT, ...cliArgs], {
        env: { ...process.env, ...extraEnv },
      });
      return { code: 0, stderr: "" };
    } catch (err) {
      return { code: err.code, stderr: err.stderr || "" };
    }
  };

  it("exits non-zero with clear error on --pair --print-url", async () => {
    const res = await runCli(["--pair", "--print-url"]);
    assert.equal(res.code, 1);
    assert.match(res.stderr, /Missing value for --pair/);
  });

  it("exits non-zero on invalid ROBINHOOD_CALLBACK_PORT", async () => {
    const res = await runCli(["--pair", "dummy-code"], { ROBINHOOD_CALLBACK_PORT: "not-a-port" });
    assert.equal(res.code, 1);
    assert.match(res.stderr, /ROBINHOOD_CALLBACK_PORT must be an integer/);
  });

  it("exits non-zero on untrusted NEXUSTRADE_API_URL schemes and injection payloads", async () => {
    const jsRes = await runCli(["--pair", "dummy-code"], {
      NEXUSTRADE_API_URL: "javascript://localhost/%0aalert(1)",
    });
    assert.equal(jsRes.code, 1);
    assert.match(jsRes.stderr, /Refusing NEXUSTRADE_API_URL/);

    const injRes = await runCli(["--pair", "dummy-code"], {
      NEXUSTRADE_API_URL: "https://nexustrade.io/$(id)",
    });
    assert.equal(injRes.code, 1);
    assert.match(injRes.stderr, /Refusing NEXUSTRADE_API_URL/);
  });

  it("exits non-zero on removed --api and --api=<url> flags", async () => {
    const res = await runCli(["--api", "https://nexustrade.io", "--pair", "dummy-code"]);
    assert.equal(res.code, 1);
    assert.match(res.stderr, /--api flag was removed/);

    const eqRes = await runCli(["--api=https://nexustrade.io", "--pair", "dummy-code"]);
    assert.equal(eqRes.code, 1);
    assert.match(eqRes.stderr, /--api flag was removed/);
  });

  it("executes main() when invoked through a symlinked bin entrypoint", async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "rh-connect-symlink-"));
    const symlinkPath = path.join(tmpDir, "nexustrade-robinhood-connect");
    try {
      fs.symlinkSync(CONNECT_SCRIPT, symlinkPath);
      assert.equal(isMainModule(symlinkPath, new URL("../connect.mjs", import.meta.url).href), true);
      assert.equal(
        isMainModule(symlinkPath, new URL("../connect.mjs", import.meta.url).href, "win32"),
        true
      );
      try {
        await execFileAsync(process.execPath, [symlinkPath, "--pair", "--print-url"]);
        assert.fail("Expected symlinked CLI invocation to exit non-zero");
      } catch (err) {
        assert.equal(err.code, 1);
        assert.match(err.stderr || "", /Missing value for --pair/);
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
