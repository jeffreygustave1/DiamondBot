# Diamond Bot API

This Cloudflare Worker serves Diamond Bot authentication, website chat, owner inbox, and Discord interaction endpoints. It is separate from Diamond Lounge.

## Live endpoints

- `GET /api/health` — Worker health.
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

Do not commit secrets, publish a private Discord bot token, or enable paid services without explicit approval.
