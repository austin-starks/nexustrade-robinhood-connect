# nexustrade-robinhood-connect

One command connects a Robinhood account to [NexusTrade](https://www.nexustrade.io):

```sh
npx nexustrade-robinhood-connect --pair <code>
```

The code comes from NexusTrade's Robinhood connect page, expires in 10 minutes, and works once. You run the command; a NexusTrade page opens in your browser and asks you to confirm the account you are connecting; then Robinhood opens and you log in and approve. The command links the result to your NexusTrade account, and the connect page updates to show you as connected.

**Only run a command you copied from your own NexusTrade connect page.** A pairing code names the account that created it. The confirm step exists so that a command someone else sends you cannot link your Robinhood login to their account: the confirm page only succeeds when your browser is signed in to the account the code names. After that, NexusTrade refreshes the connection server-side — you never need to run this again unless the link expires.

## Why a command

Robinhood's OAuth server only completes a login when the redirect lands on `localhost` (or an allowlisted commercial platform). A cloud web app cannot receive the authorization directly, so NexusTrade cannot offer its usual click-and-approve flow for Robinhood. This command is the localhost hop: the OAuth happens on your machine, and the command hands the result to NexusTrade over HTTPS.

Forwarding a port does not help — the redirect target is chosen by Robinhood's server and followed by your browser, so no tunnel changes what Robinhood is willing to redirect to.

## What happens when you run it

1. Generates a one-time secret on your machine and opens `https://nexustrade.io/live-trading/robinhood/pair` with the pairing code and that secret in the URL fragment (never sent to a server log). You confirm there while signed in to NexusTrade; the page refuses if you are signed in to a different account than the one the code names. The command waits for that confirmation, then shows the full email of the account it will link and asks you to type `yes` in the terminal before contacting Robinhood. If the page refused because the code belongs to another account, the command stops at once.
2. Registers the NexusTrade OAuth client with Robinhood's trading API. Registration is idempotent and always registers both redirects — the localhost one used here and the production one used by the web flow — so running this command never breaks the web connect flow for anyone.
3. Opens `https://robinhood.com/oauth` with a PKCE challenge. You log in and approve; Robinhood may also send an approval prompt to your phone.
   The callback listener binds to loopback only (`127.0.0.1`, plus `::1` when available) and ignores any request that does not carry this run's OAuth `state`.
4. Exchanges the returned code for access and refresh tokens.
5. Sends the tokens to `https://nexustrade.io` with your pairing code and the confirmed secret. The pairing code is a signed, 10-minute, single-use token that names your NexusTrade account and authorizes nothing else. NexusTrade checks the tokens with Robinhood before storing them, and the browser tab shows success only after NexusTrade has accepted the connection.

NexusTrade stores the tokens encrypted and performs every future token refresh server-side. The command holds no authority after the handoff.

## What it does not do

It cannot place trades, read balances, or act as your NexusTrade credentials. It reads nothing from your machine beyond its own arguments, writes nothing to disk, has zero npm dependencies, and is a single file you can read before running: [connect.mjs](connect.mjs).

## Options

| Flag | Default | Purpose |
|---|---|---|
| `--pair <code>` | required | Pairing code from the NexusTrade connect page |
| `--print-url` | off | Also print the confirm link, for when no browser opens. The link is private to this run; never send it to anyone. |

The environment variables `ROBINHOOD_REGISTER_URL`, `ROBINHOOD_AUTH_URL`, `ROBINHOOD_TOKEN_URL`, `ROBINHOOD_MCP_URL`, `ROBINHOOD_CALLBACK_PORT`, and `NEXUSTRADE_API_URL` override the corresponding endpoints. Each override must point at the owning service over `https` (`robinhood.com` or a subdomain for the Robinhood ones, `nexustrade.io` or a subdomain such as staging for `NEXUSTRADE_API_URL`) or at `localhost` for development. The command refuses any other host, because the authorization code and tokens flow through these endpoints. There is no `--api` flag; earlier versions accepted one.

## Limits

The pairing code expires in 10 minutes and can be redeemed once; generate a new one on the connect page if yours has expired. Robinhood can also expire the stored connection itself — if NexusTrade reports that a reconnect is needed, run this command again with a fresh code. The command depends on Robinhood's dynamic client registration endpoint; if Robinhood changes it, the command fails visibly rather than partially.

## Publishing

```sh
npm publish --otp
```

Bump `version` in `package.json` first. The package is fully self-contained — no build step, no dependencies.

## License

[MIT](LICENSE).
