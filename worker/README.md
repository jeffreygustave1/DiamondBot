# Diamond Bot API

This Cloudflare Worker serves Diamond Bot authentication, website chat, owner inbox, and Discord interaction endpoints. It is separate from Diamond Lounge.

## Live endpoints

- `GET /api/health` — liveness only; it does not prove that Identity storage is ready.
- `GET /api/ready` — checks the Better Auth/OIDC schema, all four enabled first-party clients and at least one signing key; returns `503` if the database is unavailable or Identity is incomplete.
- `POST /api/discord/interactions` — signed Discord interactions; requires `DISCORD_PUBLIC_KEY`.
- `/api/sites/*` — authenticated website installation management.
- `/api/widget/*` — public widget configuration and visitor conversations/messages.
- Owner inbox routes — authenticated site-owner conversation list, history, and replies.

## Website installation

1. Sign in at [diamondbot.pages.dev](https://diamondbot.pages.dev).
2. Open **Websites** and register the exact HTTPS origin for the site.
3. Save the public key and copy the installation snippet. The raw key is only shown once at creation/rotation.
4. Paste the snippet before the closing `</body>` tag and publish the site.
5. Test a visitor message on the registered origin. Use **View inbox** to read and reply.

The widget script is hosted at `https://diamondbot.pages.dev/diamond-bot-widget.js`. The browser key is public and origin-scoped; it must never be treated as an admin credential. If lost, rotate the key and update the embed snippet.

## Discord server installation

The existing Discord application (ID `1576875480575905832`) and Worker public key are configured, and the global `/diamond` command plus its four subcommands have been registered successfully. The remaining steps are to verify the Developer Portal Interactions Endpoint URL with a signed PING and install the bot in the target server. Follow [docs/DISCORD-INTEGRATION.md](../docs/DISCORD-INTEGRATION.md).

## Local development

1. Install dependencies from the repository root: `npm install`.
2. Copy `worker/.dev.vars.example` to `worker/.dev.vars` and set a long random `BETTER_AUTH_SECRET`.
3. Apply local migrations: `npx wrangler d1 migrations apply diamond-bot-db --local --config worker/wrangler.toml`.
4. Start the API: `npm run dev:api`.
5. Start the frontend separately: `npm run dev`.

Production Identity deployment and remote D1 migrations are manual-only. The deployment workflow requires both `DEPLOY` and `MIGRATE` confirmations; pushes and schedules never mutate the live identity database. The workflow verifies `/api/ready`, OIDC discovery and JWKS before it can pass.

Do not commit secrets, publish a private Discord bot token, or enable paid services without explicit approval.

## Verified password recovery (staged)
The Cloud recovery endpoints are closed unless DIAMOND_PASSWORD_RECOVERY_ENABLED is explicitly set to 1 and the already verified Brevo sender and identity secret are configured. The additive 0017 migration stores rate counters with keyed network/account identifiers. Only an existing password-backed account with a previously verified recovery email can request recovery; unknown and unverified accounts receive the same generic answer. The password reset uses Better Auth's single-use hashed reset identifier, 10-minute expiry, preserved subject and session revocation. No reset credential is included in the response or logs. The link contains a fragment on the exact DIAMONDCloud reset page, and no password is sent to Brevo. Public direct Better Auth password-reset entry points remain disabled; only the scoped Cloud recovery gateway is supported.
Before enabling: verify edge bot/abuse limits and real recipient delivery, reviewed migration/backups, actual Cloud gateway and account continuity. Do not treat an unverified legacy contact as verified.
