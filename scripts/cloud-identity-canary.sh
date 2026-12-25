#!/usr/bin/env bash
set -Eeuo pipefail
[[ "$#" == 1 && "$1" == "--disposable-local" ]] || { echo "Usage: $0 --disposable-local"; exit 2; }
[[ -x node_modules/.bin/wrangler ]] || { echo "Install pinned repository dependencies first."; exit 1; }
[[ "$(pwd -P)" == "$(git rev-parse --show-toplevel)" ]] || { echo "Run at repository root."; exit 1; }
if ss -H -ltn | awk '$4 ~ /:(18791|18792)$/ { found=1 } END { exit !found }'; then echo "Refusing occupied canary ports"; exit 1; fi
unset CLOUDFLARE_API_TOKEN CLOUDFLARE_API_KEY CLOUDFLARE_EMAIL CLOUDFLARE_ACCOUNT_ID
export WRANGLER_SEND_METRICS=false
root="$(mktemp -d -t cloud-identity-canary.XXXXXXXX)"
pid=""
cleanup(){ if [[ -n "$pid" ]];then kill "$pid" 2>/dev/null || true;wait "$pid" 2>/dev/null || true;fi;rm -rf -- "$root"; }
trap cleanup EXIT
mkdir "$root/migrations"
# New disposable CA and leaf. No broad insecure TLS override.
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$root/ca.key" -out "$root/ca.pem" -days 1 -subj "/CN=DIAMOND disposable canary CA" -addext "basicConstraints=critical,CA:TRUE" >/dev/null 2>&1
openssl req -newkey rsa:2048 -nodes -keyout "$root/server.key" -out "$root/server.csr" -subj "/CN=127.0.0.1" >/dev/null 2>&1
printf "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n" > "$root/server.ext"
openssl x509 -req -in "$root/server.csr" -CA "$root/ca.pem" -CAkey "$root/ca.key" -CAcreateserial -out "$root/server.pem" -days 1 -extfile "$root/server.ext" >/dev/null 2>&1
export NODE_EXTRA_CA_CERTS="$root/ca.pem"
if [[ "${CLOUD_IDENTITY_BROWSER_TEST:-}" == 1 ]]; then
  mkdir -p "$root/browser-home/.pki/nssdb"
  certutil -N --empty-password -d "sql:$root/browser-home/.pki/nssdb"
  certutil -A -n "DIAMOND fixture only" -t "C,," -i "$root/ca.pem" -d "sql:$root/browser-home/.pki/nssdb"
  export CLOUD_FIXTURE_BROWSER_HOME="$root/browser-home"
fi
cp worker/migrations/0001_initial.sql worker/migrations/0012_diamond_id.sql worker/migrations/0013_oauth_provider.sql "$root/migrations/"
cat > "$root/migrations/0014_fixture_only.sql" <<'SQL'
INSERT INTO oauthClient(id,clientId,disabled,skipConsent,enableEndSession,subjectType,scopes,createdAt,updatedAt,name,uri,redirectUris,postLogoutRedirectUris,tokenEndpointAuthMethod,applicationType,grantTypes,responseTypes,requirePKCE,dpopBoundAccessTokens,referenceId)
VALUES('cloud-canary','cloud-canary-client-00000000000000001',0,0,1,'public','["openid","profile"]',datetime('now'),datetime('now'),'Synthetic Cloud RP','https://cloud-rp.example.invalid','["https://cloud-rp.example.invalid/callback"]','["https://cloud-rp.example.invalid/logout"]','none','web','["authorization_code"]','["code"]',1,0,'fixture-only');
CREATE TABLE cloud_fixture_pending(token_hash TEXT PRIMARY KEY,authorize_url TEXT NOT NULL,expires_at INTEGER NOT NULL);
SQL
# Generate a separate config with an impossible production binding ID and no provider or bot credentials.
node --input-type=module - "$root" <<'NODE'
import {writeFileSync} from "node:fs";import {resolve} from "node:path";import {randomBytes} from "node:crypto";
const root=process.argv[2];writeFileSync(resolve(root,"wrangler.toml"),[
'name = "diamondcloud-identity-local-canary"','main = '+JSON.stringify(resolve("worker/src/index.ts")),
'compatibility_date = "2026-08-04"','compatibility_flags = ["nodejs_compat"]',
'[vars]','APP_ORIGIN = "https://127.0.0.1:18791"','CLOUD_IDENTITY_CONTINUATION_CANARY = "local-fixture-only"','[[d1_databases]]','binding = "DB"','database_name = "cloud-fixture-only"',
'database_id = "00000000-0000-4000-8000-000000000001"','migrations_dir = "migrations"',''].join("\n"),{mode:0o600});
writeFileSync(resolve(root,".dev.vars"),"BETTER_AUTH_SECRET="+randomBytes(32).toString("hex")+"\n",{mode:0o600});
NODE
bin="$PWD/node_modules/.bin/wrangler"
"$bin" d1 migrations apply cloud-fixture-only --local --config "$root/wrangler.toml" --persist-to "$root/state" --force >/dev/null
"$bin" dev --local --local-protocol https --https-key-path "$root/server.key" --https-cert-path "$root/server.pem" --ip 127.0.0.1 --port 18791 --config "$root/wrangler.toml" --persist-to "$root/state" >"$root/worker.log" 2>&1 &
pid=$!
for i in {1..40}; do
  if curl --cacert "$root/ca.pem" -fsS --max-time 2 https://127.0.0.1:18791/api/health >/dev/null 2>&1;then break;fi
  sleep 1
done
curl --cacert "$root/ca.pem" -fsS --max-time 3 https://127.0.0.1:18791/api/health >/dev/null
node scripts/test-cloud-identity-canary.mjs

if [[ "${CLOUD_IDENTITY_BROWSER_TEST:-}" == 1 ]]; then node scripts/test-cloud-identity-browser.mjs; fi
