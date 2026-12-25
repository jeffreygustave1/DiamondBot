# Owner-only DIAMOND profile photo

This feature stores a single actual profile photo per signed-in member. It is not a public avatar
service and does not change `user.image`, OAuth claims, other websites, or account verification.
No other owner can retrieve the photo by ID, and the browser must not put the image in localStorage.

## Contract

- Exact Worker path `/api/identity/profile-photo`; no query parameters, arbitrary URL, owner IDs,
  multipart data, or DELETE action. Cloud's same-origin gateway may forward with authority cookie
  and authority Origin, enforcing incoming Cloud origin and request size first.
- GET: active signed full-account Better Auth session, checked without cookie cache and matched to
  live persisted session owner and expiry. An explicit cross-origin request is rejected. Returns
  `200 image/jpeg` with private no-store, same-origin resource policy, and nosniff; or
  `404 {"error":"NO_PROFILE_PHOTO"}`. Scoped native enrollment/bootstrap state is not a full
  member session. External backup email verification is not a prerequisite for private photo
  operations if a genuine native full session exists.
- POST: same session and exact configured Origin, raw `Content-Type: image/jpeg`, maximum
  131072 bytes, width/height 1–512. Accepts baseline sequential single-scan grayscale or
  RGB/YCbCr JPEG. Validates dimensions, sampling factors, quantization/Huffman tables, expected
  entropy blocks and exact EOI; rejects progressive/multiple scans, comments, EXIF, thumbnails,
  unknown metadata, trailing content and malformed entropy. Browser-generated bounded single
  RGB ICC APP2 is stripped entirely before validation and never stored or returned. Canvas
  re-encoding is required by the UI. Upload is one explicit user action.
- POST success: `200 {"ok":true}`, persisted replacement, GET can be fetched to show canonical
  sanitized bytes. No photo in JSON or logs. Errors: 401 signed session missing/revoked,
  403 origin mismatch, 400 unexpected query, 413 size, 415 unsupported/invalid JPEG,
  429 capacity/rate quota, 503 unavailable (no fake success). Every response is no-store.

## Storage and budgets

Apply additive migration 0021 after reviewed native identity migration 0020. Private D1 BLOB
one row per owner, account deletion cascades for media, no public URL/host. Atomic reservation and
upsert check live owner session in the same D1 batch. Global maximum 512 current owners
(64 MiB worst-case media bytes), 100 successful writes/day, 5/account/day, 30-second minimum
between successful writes; successful reservations are retained eight days and pruned in bounded
batches. Existing owners can replace their slot at the storage ceiling. No paid service or new
storage binding. Account removal cannot refund today's write quota.

Browser should display canonical returned bytes through a transient object URL, revoke it on
account changes, sign-out or replacement, and never show old owners' photo after sign-out.
Do not treat upload as identity verification or expand social privileges. No photo lookup by email,
username, public avatar URL or other member identifier.

## Verification

`node --test scripts/test-profile-photo-jpeg.mjs` checks strict JPEG grammar and actual synthetic
Chromium canvas fixture in `scripts/fixtures/profile-photo-canvas.jpg` (only colored rectangles,
no personal photo). Real canvas ICC is stripped and sanitized output validates. Invalid dimensions,
metadata, progressive mode, trailing bytes, truncated data and bad entropy rejected.

`node scripts/test-profile-photo-worker.mjs` bundles the actual Worker and real Better Auth
against an isolated SQLite database, applies the full migration chain in disposable storage, and
runs actual signed owner sessions. It verifies forged/revoked/anonymous rejection, two independent
owners, wrong origins/query/MIME, size and invalid metadata, one-slot replacement, durable global
and account quotas, private cache headers, and foreign-key integrity. Real workerd compatibility
2026-08-04 with disposable Miniflare D1 and real Better Auth also passed the synthetic Chromium
upload→sanitized BLOB→authenticated GET→anonymous denied path. No production data accessed,
no paid services, and no production deploy in this isolated change.
