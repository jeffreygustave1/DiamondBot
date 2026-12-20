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

The Discord interaction handler and command-registration script exist, but a live Discord application has not yet been configured and verified. To finish server installation, the owner must create or select the Discord application, configure its public key on the Worker, register the command using the application ID and bot token held securely, validate the interactions endpoint, and generate the server invite URL. See [Discord setup](docs/DISCORD-INTEGRATION.md).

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
