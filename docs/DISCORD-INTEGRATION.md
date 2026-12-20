# Discord server installation

**Existing application status:** Application ID `1576875480575905832` is already configured in the Worker, the matching public key is deployed, and the global `/diamond` command with four subcommands was successfully registered through GitHub Actions. Do not create a duplicate application. The remaining live checks are to confirm the Developer Portal Interactions Endpoint URL accepts a signed PING and to add the bot to the target server.

The API has a signed Discord interactions endpoint and a basic `/diamond` slash command. An optional, separate Windows-hosted voice process is now provided in [`../voice-bot/`](../voice-bot/). It uses the same Discord bot account but runs locally because Cloudflare Workers do not maintain Discord voice gateway connections.

## One-time application setup

1. Open the [Discord Developer Portal](https://discord.com/developers/applications) and create an application named **Diamond Bot** (or select the existing Diamond Bot application if one already exists).
2. In **General Information**, copy the **Application ID** and **Public Key**.
3. In **Bot**, add a bot user and reset/copy its token. Treat the token like a password: never paste it into ChatGPT, source code, screenshots, or frontend environment variables.
4. Under **Installation**, enable **Guild Install** and add the `bot` and `applications.commands` scopes. The initial slash-command-only version needs no Administrator permission and no message-content, members, or presence privileged intents.
5. Configure the production Worker variable `DISCORD_PUBLIC_KEY` with the application's Public Key. Keep the production API endpoint as:
   `https://diamond-bot-api.jeffreygustave1.workers.dev/api/discord/interactions`
6. In **General Information → Interactions Endpoint URL**, enter that URL and save. Discord must accept its signed PING/PONG validation.
7. Register the global slash command by running the repository helper from a secure local shell:
   ```sh
   DISCORD_APPLICATION_ID="YOUR_APPLICATION_ID" DISCORD_BOT_TOKEN="YOUR_BOT_TOKEN" node scripts/register-discord-commands.mjs
   ```
   Do not commit a `.env` file containing the token. The helper replaces the global `/diamond` command definition.

## Server invite link

After the application exists, replace `APPLICATION_ID` in this URL with its numeric Application ID:

```
https://discord.com/oauth2/authorize?client_id=APPLICATION_ID&scope=bot%20applications.commands&permissions=0
```

Open the resulting link, choose the target server, review the requested scopes, and authorize. The first version responds to `/diamond help`, `/diamond status`, and `/diamond website`.

## Optional voice radio

For always-on voice playback, follow [`../voice-bot/README.md`](../voice-bot/README.md). The voice process runs on the owner's PC and requires the PC to remain awake and online. It needs the bot's Guilds and Guild Voice States gateway intents and only View Channel, Connect, and Speak permissions in the target voice channel. Do not grant Administrator. The current default stream is MUGEN Radio's lofi ambient stream; its stated CC BY-NC 4.0 terms require non-commercial use and attribution.

## Current boundaries

The Cloudflare Worker itself remains slash-command-only; voice playback is handled by the separate local process. The platform still does not relay arbitrary server chat messages or synchronize Discord membership with Diamond Bot accounts.

## Automated tests

GitHub Actions tests signed PING, the slash-command replies, invalid signatures, and stale timestamps using temporary test keys. These tests do not substitute for creating and validating the real Discord application.

## Official references

- https://discord.com/developers/applications
- https://docs.discord.com/developers/platform/oauth2-and-permissions
- https://docs.discord.com/developers/interactions/receiving-and-responding
- https://docs.discord.com/developers/interactions/application-commands


## Diamond Bot profile images

The repository's `public/diamond.gif` is used for the animated bot avatar. The profile-image workflow prepares a square animated GIF for the bot avatar and a square PNG from the GIF's first frame for the application icon, then updates both through Discord's authenticated API using the `DISCORD_BOT_TOKEN` GitHub Actions secret. It verifies the returned bot avatar hash is animated and that the application icon was saved. The token is never written to logs or repository files.
