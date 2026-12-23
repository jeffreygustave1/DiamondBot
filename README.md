# Diamond Bot

Diamond Bot is an independent website-support and community bot platform. Website owners can install the hosted chat widget on their own domains; Discord server installation is the next adapter rollout.

## Live website installation

1. Open [Diamond Bot](https://diamondbot.pages.dev) and create/sign in to your account.
2. Open **Websites** and register the exact HTTPS origin (for example, `https://example.com`; do not include a page path).
3. Save the public site key shown after registration. The dashboard also provides a copyable installation snippet.
4. Paste the snippet into the website template immediately before `</body>`, then publish the site.
5. Open the published site from its registered origin and send a test message. Return to **Websites → View inbox** to inspect the conversation and reply as the owner.

The snippet loads `https://diamondbot.pages.dev/diamond-bot-widget.js`. Public site keys identify an installation; they are not administrative credentials. Never place private credentials or a Discord bot token in browser code. If the original key is no longer available, use **Rotate key** and replace the old snippet.

## Current capabilities

- Account-scoped website registration and management.
- Per-site public key hashing, origin-checked widget configuration, enable/disable, and key rotation.
- Responsive embeddable website chat widget.
- Stored visitor conversations, AI-assisted responses with a shared conservative daily budget, and an owner inbox with direct replies.
- Discord signed-interaction endpoint and a basic `/diamond` slash-command handler (`help`, `status`, `website`).
- Optional Windows-hosted Discord voice radio process in [`voice-bot/`](voice-bot/), kept separate from the Cloudflare Worker and website widget.

## Discord server installation status

The existing Discord application is configured in production (Application ID: `1576875480575905832`), its public key is set on the Worker, and the global `/diamond` command with `help`, `status`, `website`, and `watch-catalog` subcommands was successfully registered. The remaining steps are to confirm Discord's Interactions Endpoint URL accepts signed PING requests and install the bot in the target server. [Add Diamond Bot to a server](https://discord.com/oauth2/authorize?client_id=1576875480575905832&scope=bot%20applications.commands&permissions=0). See [Discord setup](docs/DISCORD-INTEGRATION.md).

## Architecture and security

- [Platform integration architecture](docs/PLATFORM-INTEGRATIONS.md)
- [Discord integration setup](docs/DISCORD-INTEGRATION.md)
- [Worker API setup](worker/README.md)

Website data is tenant-scoped. Public site keys are never admin credentials. Keep bot tokens and provider secrets in secure secret stores, never in source code or website snippets. No paid services or plan upgrades should be enabled without explicit approval.

## Development

```sh
npm install
npm run dev
npm run build
```

## Verified autonomous changes

DiamondBot agent branches use the `Diamond Bot CI` and `Diamond Bot local verification` workflows. Same-repository agent pull requests are automatically squash-merged only after both checks pass. Production D1 migrations, Worker deployment configuration, credential files, and workflow changes remain protected for manual review.
