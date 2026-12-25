# Full public DIAMOND sign-in ID

DIAMOND sign-in address is the complete cosmetic ID, for example
`member@Diamond.com` (suffix case-insensitive). It is not an external mailbox.
Real primary/verified linked external email addresses remain normal addresses.
Signup still accepts the bare username because the suffix is presented separately.
No automatic suffix appending by browser or server.

## Safe staged activation

The server always accepts the full ID. Until explicit
`DIAMOND_FULL_ID_REQUIRED=1`, old cached clients can still send a valid bare
handle; it follows the same password and trusted-device policy. This compatibility
mode prevents breaking existing bridges while updated clients load. Updated
Cloud and Bot sign-in UI must require the complete address and send it unchanged.
After production browser/bridge verification, opt in via
`full_id=FULL-ID` in the reviewed deployment workflow. No migration/secrets needed
other than the explicit flag. With strict flag set:
- Public trusted `/api/identity/sign-in/start` and legacy trusted recovery start
  (password-backed returning sign-in), native passkey return/start and native
  offline recovery/start accept a full ID or existing actual external email
  allowed by that lane. Bare returns HTTP 400, code `FULL_DIAMOND_ID_REQUIRED`.
- Public native provisional `/native-first/resume` accepts only full ID; a
  provisional account cannot have a verified alias. Native registration
  `/native-first/start` keeps the bare signup username. Internal Better Auth
  username calls behind the Worker remain bare.
- Public direct Better Auth `/api/auth/sign-in/username` accepts full ID, then
  trusted Worker strips precisely the suffix. The `sign-in/email` endpoint
  accepts actual external address or safely forwards a full DIAMOND ID to
  username sign-in. Bounded JSON/form request transformation preserves all
  signed OAuth continuation fields. Encoded/trailing direct route aliases do
  not bypass validation. No direct plugin sign-in bypass.
- Malformed identifiers/internal placeholder addresses rejected; clear
  `INVALID_SIGN_IN_IDENTIFIER` or `FULL_DIAMOND_ID_REQUIRED`, no account existence
  info. Verification, existing immutable username/user ID/OAuth subject, alias
  lookup, native proof, password hashes and QR trust rules are unchanged.
- Google and all other unrelated OAuth methods untouched. Password reminder
  and generic forgot-password lookup are not sign-in endpoints; existing
  privacy-preserving behavior unchanged. No new email provider or password reset.
- Bot own UI uses full ID only for sign-in, bare username only for signup; Cloud
  UI/Gateway updated separately. Cache/bridge rollout is a prerequisite to
  turning on strict flag.

## Tests

`node --test scripts/test-signin-identifier.mjs` checks strict vs compatibility,
case-insensitive suffix, normal external address, malformed/internal rejection,
direct route normalization, signed OAuth fields retained, encoded route guard,
and untouched signup. Existing actual Worker signed-session native V2 and
legacy trust fixtures exercise both flag states, full/case-mixed username and
email sign-in, bare rejection, trusted/native return/explicit resume/offline
recovery, signup and OAuth. Additional alias/settings/QR regressions use full
addresses or actual verified aliases, not bypassed account rules. CI includes
identifier tests. No live deployment or real member data touched.
