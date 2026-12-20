# Diamond Bot — Multi-platform integration platform

## Product decision

Diamond Bot is an independent platform and service. Diamond Lounge is its first-party community, not its owner or a required dependency. Discord is one adapter among several. Any third-party website should be able to integrate Diamond Bot without joining Diamond Lounge or Discord.

## Target integration surfaces

1. **Embeddable website widget** — a small script tag that loads a hosted chat panel and identifies the registered website using a public site key.
2. **HTTP API** — documented endpoints for developers who want a fully custom interface or server-side integration.
3. **Discord adapter** — signed HTTP interactions for slash commands; optional Gateway features only when a future feature actually requires them.
4. **First-party Diamond Bot website** — account, community, settings, integration management, usage and moderation dashboards.
5. **Future adapters** — mobile applications and other community platforms, built against the same platform API.

## Tenant and security model

Every third-party installation is a tenant (a registered site/application) owned by a Diamond Bot account. A tenant has its own settings, one currently configured allowed origin, usage counters, bot appearance, welcome text, and a future conversation namespace. Multiple origins, quotas, and rate limiting remain follow-up work.

- A site key is a public identifier, not a credential. It may appear in browser source and must never authorize administrative actions.
- Private API credentials are generated only for server-to-server integrations. Store only a cryptographic hash of each secret; show the raw secret once at creation and support rotation/revocation.
- Every request resolves to exactly one tenant before reading or writing tenant data. All tenant-owned rows carry a tenant/site ID and every query scopes by that ID.
- The current public configuration endpoint validates the browser Origin against the tenant's single configured origin and returns only public display settings. CORS is not authentication; do not use this read-only endpoint as authorization for future write operations.
- Public site keys are random, tenant-scoped identifiers. The API stores only their SHA-256 hashes and shows the raw key once at creation or rotation.
- The current usage counter records widget-configuration requests only. It is not a quota or rate limiter.
- Rate-limit by tenant and visitor/IP, cap request and message sizes, and provide owner-visible usage controls. Add abuse reporting, blocking, and moderation controls before public rollout.
- Visitors receive opaque, scoped identifiers. Do not expose internal user IDs, private integration secrets, or another tenant's conversation history.
- Use prepared SQL statements, strict input validation, no-store responses for private data, and explicit retention/deletion controls.

## Suggested public installation experience

1. An owner creates a Diamond Bot account.
2. The owner registers a site and verifies control of its domain.
3. The owner configures the allowed origin, display name, avatar, colors, welcome message, and enabled features.
4. The dashboard issues a public site key and copyable embed snippet.
5. The owner pastes the snippet into their website. The widget loads from Diamond Bot's hosted origin and calls only public, tenant-scoped endpoints.
6. The owner can rotate the public key, revoke the installation, disable the widget, export/delete its data, and inspect usage.

Illustrative snippet (the final hostname and attribute names are assigned when the widget is implemented):

```html
<script
  src="https://BOT_HOST/widget.js"
  data-site-key="PUBLIC_SITE_KEY"
  async
></script>
```

The browser snippet must not contain a Discord bot token, private API key, Cloudflare credential, or model-provider secret.

## API shape (proposed; not yet a published compatibility contract)

- POST /api/v1/sites — create a site for an authenticated owner.
- GET /api/v1/sites — list sites owned by the current account.
- PATCH /api/v1/sites/:siteId — update appearance and safe configuration.
- POST /api/v1/sites/:siteId/keys/rotate — rotate the public site key.
- POST /api/v1/sites/:siteId/verify-domain — start domain verification.
- GET /api/v1/widget/config — public, origin-checked configuration lookup.
- POST /api/v1/widget/conversations — create or resume a visitor-scoped conversation.
- POST /api/v1/widget/conversations/:id/messages — send a visitor message.
- GET /api/v1/widget/conversations/:id/messages — retrieve only that visitor's conversation.

These routes are design targets, not claims that the endpoints already exist.

## Shared intelligence and adapter boundary

Platform identity, tenant isolation, moderation, conversation storage, usage metering, and response generation belong in the central service. Each adapter translates its platform's identity and events into this shared service. Discord-specific code must not become the source of truth for website users or website settings.

The first Discord release remains intentionally limited to signed slash-command interactions. It does not need Administrator permission, message-content intent, member intent, or presence intent. Add server linking only after the Discord app is owned by the user, the production endpoint is deployed and validated, and the target server owner explicitly approves installation.

## Cost and rollout guardrails

- Keep development local until the owner explicitly approves production resources and deployment.
- Prefer free-tier-compatible infrastructure, but never promise unlimited or permanently free hosting.
- Do not enable paid plans, paid AI inference, paid email, paid media, custom domains, or billing upgrades without explicit approval.
- Set conservative per-tenant quotas and request-size limits before inviting external sites.
- Launch in stages: internal tests, Diamond Lounge integration, THE AGENTS Discord integration, then a small external website beta.
- Voice/video, cross-platform identity linking, and real-time relaying are later milestones. They can create significant bandwidth, abuse, and provider costs and must be separately reviewed.

## Current implementation status

The React/TypeScript website, Better Auth account flow, Cloudflare Worker API, and D1-backed community/media features are implemented. The multi-tenant website registration API, public origin-checked widget configuration, visitor conversation/message endpoints, owner inbox and replies, public-key rotation, per-visitor daily request cap, per-site daily message cap, and shared daily AI budget are implemented in the Worker.

Production D1 migrations through `0011_owner_replies.sql` have been applied. The deployed Worker has both D1 and Workers AI bindings. Website chat uses the Workers AI model `@cf/meta/llama-3.2-3b-instruct`; when inference is unavailable or the shared daily budget is exhausted, the visitor message is still saved and the owner can reply from the inbox. Automated local verification now covers widget message persistence, owner replies, and tenant isolation.

The current AI feature is **website customer-support chat**. It is not a source-code audit, watchdog, or general-purpose autonomous agent. No separate v19 audit/inference engine is present in this repository.

Remaining launch work includes verifying the configured Discord interactions endpoint with a signed PING and installing the bot in the target server, domain-control verification for website registrations, stronger abuse/moderation controls, visitor data export/deletion and retention tooling, and a production end-to-end test using a real registered website. The current request caps are basic safeguards, not a complete anti-abuse system. Do not describe the service as fully production-ready until these remaining controls and live integration tests are completed.
