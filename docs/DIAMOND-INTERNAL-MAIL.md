# DIAMOND Mail — internal member messaging

Mail is a real DIAMOND-to-DIAMOND messaging service, not an Internet email provider. Members send to a verified DIAMOND ID (username); cosmetic username@Diamond.com is accepted only as an internal alias, never resolved through DNS or SMTP. No external addresses, attachments, external forwarding, fake test/demo messages, domain ownership or mail provider required. Internal sign-in verification requests remain separate from personal messages.

## Storage and authorization

Dedicated Cloudflare D1 binding `MAIL_DB` -> `diamondmail-internal` (separate from identity DB). Migration `worker/mail-migrations/0001_internal_mail.sql` applies only to this database. Set dedicated server secret `DIAMOND_MAIL_SECRET` to 64 hex characters (32 cryptographically random bytes), and `DIAMOND_INTERNAL_MAIL_ENABLED=1` only after review and canary. Default off. Required dedicated `DIAMOND_MAIL_EDGE_LIMITER` binding, 60 requests/min per network address, runs before account lookup. Missing binding, key or disabled flag fail closed.

Every Mail action resolves a current real signed, fresh DIAMOND session and checks actual email verification or durable native verified-device proof. Browser-provided owner IDs and token claims are never authority. Recipient lookup uses exact indexed username from Identity and the same authoritative verification checks; native proof requires its approved feature state. Mail owns immutable opaque account IDs and per-owner mailbox UUIDs. No unverified account can list, read, compose, receive newly resolved delivery or create mailbox. A recipient revoked after identity resolution still cannot read or act through the session gate. Identity DB and Mail transactions are separate; no cross-database transaction or invented identity.

All message subjects, bodies, from/recipient usernames and draft content are separately encrypted with AES-256-GCM, per-owner HKDF-derived encryption key and random 96-bit IVs. Associated data includes immutable owner account ID, message ID, version and part (summary/body). Summary decryption does not fetch/decrypt body for lists. Keys never leave Worker; no plaintext log, server logs or D1 storage of message contents. Metadata (owner/mailbox UUID, folder, timestamps, revision, ciphertext size) is not encrypted; server may access it for routing and retention. This is application-level at-rest encryption, **not end-to-end encryption**. Verify dedicated secret backup; loss means contents cannot decrypt. Key rotation requires reviewed migration.

## Message semantics

Each owner gets a real internal mailbox on first authenticated use. Compose saves encrypted draft; editing uses revision compare. Optional clientRequestId UUID idempotently creates the same draft on retry. Send atomically checks draft status/revision, reserves durable daily global/account/pair/recipient budgets, moves sender copy to Sent, and inserts a freshly encrypted independent Inbox copy for each verified recipient in one D1 batch. Any quota, budget or insert failure rolls back all delivery. A repeat send of the same draft returns the existing Sent ID without a duplicate. Self-mail is allowed: separate Inbox/Sent IDs/ciphertexts in one transaction. No auto send or external forwarding. Reply/forward creates a new editable draft from selected accessible content and only sends on explicit action.

Inbox/Sent/Drafts/Archive/Junk/Trash and Starred are owner-scoped views. Read/star changes and move/restore operate only on owner copy. Trash is reversible; permanent DELETE only for an owner’s already trashed copy, after explicit UI confirmation. Recipient deletion cannot delete sender copy; no automatic deletion or unrequested archive. Keyset cursor pagination max 100 entries per page, owner/folder indexed by creation time; nextCursor opaque URL-safe token or null. Sent order uses actual send timestamp.

## Free-tier caps (conservative pilot)

- Per body 16 KiB UTF-8, subject 160 chars, max 5 distinct verified recipients; JSON payload bounded 24 KiB. No external attachments.
- Per owner: 500 message records and 5 MiB encrypted storage (ciphertext + 512-byte overhead per copy).
- Global: 10,000 mailboxes, 20,000 active message records, 200 MiB encrypted storage with accounting overhead; below dedicated free 500 MB D1 DB capacity. Trigger checks roll back any overflow. Storage accounting tracks insert/update/delete; no evictions.
- UTC day: 3000 authenticated Mail API requests/global, 250/owner (use manual refresh, no continuous polling); draft writes 1500/global, 100/owner; message changes 3000/global, 200/owner.
- Delivery: 30 sends/sender/day, 300 recipient copies/global/day, 60 copies/recipient/day, 10 copies/sender-recipient pair/day. Durable ceilings are SQL CHECK constraints within atomic batch; keys HMAC-pseudonymized. Edge 60/min before any identity DB access. Failure returns rate/quota error without partial delivery. No refund for failed authenticated request attempts. Daily budget rows are retained; operators should prune old budget rows with a bounded reviewed maintenance job and monitor actual D1 usage/headroom before increasing limits. Shared account daily reads/writes remain subject to provider limits.

## HTTP contract

Worker `/api/identity/mail/...`; Cloud same-origin gateway `/api/mail/...` passes only real secure session cookie, exact Cloud Origin for mutation, never token headers or client identity. JSON no-store responses. IDs UUIDs, timestamps ISO strings. Recipients are `{email:username,type:'to'}` (historical key name compatibility; not Internet address).

- GET session -> {authenticated:true,username,outboundReady:true,transport:'diamond-internal',externalMailReady:false}.
- GET mailboxes -> {mailboxes:[{id,address:username,status:'active',quota_bytes,used_bytes,created_at}]}.
- GET messages?mailboxId=...&folder=inbox|sent|drafts|archive|junk|trash|starred&limit=1..100[&cursor=...] -> {messages:[{id,direction:'inbound'|'outbound',status:'received'|'draft'|'sent',from_address,subject,body_size,is_read,is_starred,created_at,sent_at,folder_key}],nextCursor:null|string}.
- GET messages/:id/body -> {message:{id,mailboxId,direction,status,from,fromAddress,subject,recipients,body,isRead,isStarred,folder,createdAt,sentAt}}.
- POST drafts {mailboxId,subject,body,recipients,clientRequestId?} -> 201 {draft}; PATCH drafts/:id same fields except clientRequestId -> {draft}.
- POST messages/:id/send {} -> {ok:true,messageId,status:'sent'}.
- PATCH messages/:id {folder:'archive'|'junk'|'trash'|'restore',isRead?,isStarred?} -> {ok:true,message}.
- DELETE messages/:id {} -> {ok:true}, only Trash copy.
- Uniform errors: AUTHENTICATION_REQUIRED 401, VERIFIED_ACCOUNT_REQUIRED/FORBIDDEN 403, INVALID_REQUEST 400, NOT_FOUND 404, RECIPIENT_UNAVAILABLE/MAIL_QUOTA_EXCEEDED/DRAFT_CONFLICT 409, TRY_LATER 429, MAIL_UNAVAILABLE 503. No raw SQL/provider/secret errors exposed.

## Verification and release

`node scripts/test-internal-mail.mjs`: source-only actual Worker, genuine signed native passkey activated account and legacy account actually email-verified by captured synthetic OTP; unverified user rejected, separate disposable SQLite D1-style identity and Mail, actual encryption, atomic delivery, concurrently retried send, owned read/star/archive/junk/trash/delete, reply/forward, self-mail, pagination, unauthorized cross-owner and recipient rejection, edge denial before DB touch, daily/storage rollback, no external mail. Synthetic identity verification mock only, no real provider, account, message or network.

CI tests fixture and applies Mail migration to isolated local D1 explicitly, separate from identity migrations. Reviewed production command (root/operator only): `npx wrangler d1 migrations apply diamondmail-internal --remote --config worker/wrangler.toml`; verify exact MAIL_DB binding and migration target before running (never apply Mail schema to identity). Then approved Worker deployment with flag off, validate readiness and isolated Cloud gateway; install dedicated secret via secure provider and explicit activation workflow, verify two disposable real native accounts send/read/owner-denied through actual Cloud Mail, monitor free-tier quotas. No direct deployment or production changes by this branch.

