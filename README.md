# nexustrade-robinhood-connect

One command connects a Robinhood account to [NexusTrade](https://www.nexustrade.io):

```sh
npx nexustrade-robinhood-connect --pair <code>
```

The code comes from NexusTrade's Robinhood connect page and expires in 10 minutes. You run the command; a browser window opens; you log in to Robinhood and approve the connection. The command then links the result to your NexusTrade account, and the page updates to show you as connected. After that, NexusTrade refreshes the connection server-side — you never need to run this again unless the link expires.

## Why a command

Robinhood's OAuth server only completes a login when the redirect lands on `localhost` (or an allowlisted commercial platform). A cloud web app cannot receive the authorization directly, so NexusTrade cannot offer its usual click-and-approve flow for Robinhood. This command is the localhost hop: the OAuth happens on your machine, and the command hands the result to NexusTrade over HTTPS.

Forwarding a port does not help — the redirect target is chosen by Robinhood's server and followed by your browser, so no tunnel changes what Robinhood is willing to redirect to.

## What happens when you run it

1. Registers the NexusTrade OAuth client with Robinhood's trading API. Registration is idempotent and always registers both redirects — the localhost one used here and the production one used by the web flow — so running this command never breaks the web connect flow for anyone.
2. Opens `https://robinhood.com/oauth` with a PKCE challenge. You log in and approve; Robinhood may also send an approval prompt to your phone.
3. Exchanges the returned code for access and refresh tokens.
4. Sends the tokens to `https://nexustrade.io` with your pairing code — a signed, 10-minute token that names your NexusTrade account and authorizes nothing else.

NexusTrade stores the tokens encrypted and performs every future token refresh server-side. The command holds no authority after the handoff.

## What it does not do

It cannot place trades, read balances, or act as your NexusTrade credentials. It reads nothing from your machine beyond its own arguments, writes nothing to disk, has zero npm dependencies, and is a single file you can read before running: [connect.mjs](connect.mjs).

## Options

| Flag | Default | Purpose |
|---|---|---|
| `--pair <code>` | required | Pairing code from the NexusTrade connect page |
| `--api <url>` | `https://nexustrade.io` | NexusTrade API base URL (for staging or local development) |

The environment variables `ROBINHOOD_REGISTER_URL`, `ROBINHOOD_AUTH_URL`, `ROBINHOOD_TOKEN_URL`, `ROBINHOOD_MCP_URL`, `ROBINHOOD_CALLBACK_PORT`, and `NEXUSTRADE_API_URL` override the corresponding endpoints.

## Limits

The pairing code expires in 10 minutes; generate a new one on the connect page if yours has expired. Robinhood can also expire the stored connection itself — if NexusTrade reports that a reconnect is needed, run this command again with a fresh code. The command depends on Robinhood's dynamic client registration endpoint; if Robinhood changes it, the command fails visibly rather than partially.

## Publishing

```sh
npm publish --otp
```

Bump `version` in `package.json` first. The package is fully self-contained — no build step, no dependencies.

## License

[MIT](LICENSE).
