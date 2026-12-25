# DIAMONDCloud Identity relocation canary

Detached test branch only. Same existing DiamondBot Better Auth/issuer worker,
not a second incompatible issuer implementation. The disposable configuration
substitutes a local Cloud issuer origin on 127.0.0.1:18791, separately registered
reserved synthetic HTTPS relying-party callback at cloud-rp.example.invalid and fresh SQLite/D1 emulator.
It omits production registry, secret values, bindings and provider settings.
The temporary signing and account data are never production credentials.
No callback network request is necessary: the test checks its exact URL and
state, then the synthetic RP exchanges the code. Actual app browser/BFF and
native device verification remain separate staged tests.

The script uses local-only Wrangler emulator, one fresh DB, only migrations
from the existing issuer schema plus the synthetic registry row; it refuses
occupied ports, uses throwaway randomly generated secret, cleans up and never
deploys. Existing issuer readiness endpoint's four production client checks
do not apply to this fixture-only registry. The test logs no passwords/tokens.

For an actual move: choose a stable controlled HTTPS identity origin, preserve
existing account identities via a reviewed encrypted restore of authorized
identity data and protected signing keys (not a Git bundle), fresh issuer
metadata and exact callback registry, dual old/new issuer-aware immutable
subject mapping, forced reauth and one-app canary, not email/username
auto-linkage. The old issuer remains available through verified rollback.
The currently live issuer still uses its existing DIAMOND-ID claim namespace;
the canary does not change that claim or pretend to activate the target issuer.
Authorize public ingress, TLS/renewal and backups only after tested operator
control. Never expose admin, database or private keys. No public redirect,
DNS, billing, production database or trusted-device activation.
