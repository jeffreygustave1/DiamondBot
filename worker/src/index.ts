import { betterAuth } from 'better-auth';
import { APIError } from 'better-auth/api';
import { username, jwt } from 'better-auth/plugins';
import { oauthProvider, verifyOAuthQueryParams } from '@better-auth/oauth-provider';
import { handleSiteRoutes } from './sites';
import { handleWidgetRoutes } from './widget';
import { handleLoungeRoutes } from './lounge';
import { getWatchCatalog } from './watch-catalog';
import { createLegacyQr, createLegacyQrSender, legacyQrSecretReady } from './identity-legacy-qr.mjs';
import { createQrSignIn, qrSecretReady } from './identity-qr-signin.mjs';
import { createInternalMail, mailKeyReady } from './identity-internal-mail.mjs';
import { createNativeFirst, nativePlaceholder } from './identity-native-first.mjs';
import { createTrustedSigninPush } from './identity-trusted-push.mjs';
import { createTrustedSignIn, createBrevoBackupSigninSender, coarseSignInLocation } from './identity-trusted-signin.mjs';
import { claimLegacyId } from './identity-claim.mjs';
import { createBrevoVerificationSender, handleEmailVerification } from './identity-email-verification.mjs';
import { createBrevoRecoverySender, handleIdentityRecovery } from './identity-recovery.mjs';
import { createBrevoIdRecoverySender, handleIdRecovery } from './identity-id-recovery.mjs';
import { preparePublicPasswordSignIn } from './identity-signin-identifier.mjs';
import { handleProfilePhoto } from './identity-profile-photo.mjs';
import { handleScopedProfilePhoto, handleScopedProfileAccount, handleScopedProfileRevoke, guardProfileRefresh, PROFILE_SCOPE, PROFILE_RENEWAL_SCOPE } from './identity-profile-photo-scoped.mjs';
import { handleManagedDevices, lockedDeviceCookie } from './identity-managed-devices.mjs';
import { handleAccountSettings } from './identity-account-settings.mjs';
import { createVerifiedEmailAliasLookup, createBrevoEmailAliasSender, handleEmailAlias } from './identity-email-alias.mjs';

interface Env {
  DB: D1Database;
  MAIL_DB?: D1Database;
  DIAMOND_INTERNAL_MAIL_ENABLED?: string;
  DIAMOND_MAIL_SECRET?: string;
  DIAMOND_MAIL_EDGE_LIMITER?: {limit(input:{key:string}):Promise<{success:boolean}>};
  AI?: { run(model: string, input: { messages: Array<{ role: 'system' | 'user' | 'assistant'; content: string }>; max_tokens: number; temperature: number }): Promise<unknown> };
  BETTER_AUTH_SECRET: string;
  APP_ORIGIN: string;
  DISCORD_PUBLIC_KEY?: string;
  DIAMOND_EMAIL_VERIFICATION_ENABLED?: string;
  DIAMOND_OTP_SECRET?: string;
  DIAMOND_FULL_ID_REQUIRED?: string;
  DIAMOND_ACCOUNT_SETTINGS_ENABLED?: string;
  DIAMOND_MANAGED_DEVICES_ENABLED?: string;
  DIAMOND_MANAGED_DEVICE_SECRET?: string;
  DIAMOND_ACCOUNT_SETTINGS_SECRET?: string;
  DIAMOND_ACCOUNT_SETTINGS_EDGE_LIMITER?: {limit(input:{key:string}):Promise<{success:boolean}>};
  DIAMOND_EMAIL_ALIAS_ENABLED?: string;
  DIAMOND_EMAIL_ALIAS_SECRET?: string;
  DIAMOND_TRUSTED_SIGNIN_ENABLED?: string;
  DIAMOND_BACKUP_SIGNIN_ENABLED?: string;
  DIAMOND_TRUSTED_SIGNIN_SECRET?: string;
  DIAMOND_NATIVE_FIRST_ENABLED?: string;
  DIAMOND_NATIVE_ONBOARDING_ENABLED?: string;
  DIAMOND_QR_SIGNIN_ENABLED?: string;
  DIAMOND_LEGACY_QR_ENROLLMENT_ENABLED?: string;
  DIAMOND_LEGACY_QR_SECRET?: string;
  DIAMOND_LEGACY_QR_EDGE_LIMITER?: {limit(input:{key:string}):Promise<{success:boolean}>};
  DIAMOND_QR_SIGNIN_SECRET?: string;
  DIAMOND_QR_EDGE_LIMITER?: {limit(input:{key:string}):Promise<{success:boolean}>};
  DIAMOND_OAUTH_REQUIRE_VERIFIED?: string;
  DIAMOND_SITE_PROFILE_SCOPE_ENABLED?: string;
  DIAMOND_SITE_PROFILE_RENEWAL_ENABLED?: string;
  DIAMOND_NATIVE_FIRST_SECRET?: string;
  DIAMOND_NATIVE_FIRST_RATE_LIMITER?: {limit(input:{key:string}):Promise<{success:boolean}>};
  // Explicitly opt-in; never expose the VAPID private JWK to clients.
  DIAMOND_TRUSTED_PUSH_ENABLED?: string;
  DIAMOND_TRUSTED_PUSH_VAPID_PRIVATE_JWK?: string;
  DIAMOND_TRUSTED_PUSH_VAPID_SUBJECT?: string;
  // Configure a dedicated Workers Rate Limiting binding before opt-in rollout.
  DIAMOND_TRUSTED_SIGNIN_RATE_LIMITER?: { limit(input:{key:string}):Promise<{success:boolean}> };
  BREVO_API_KEY?: string;
  BREVO_VERIFICATION_FROM?: string;
  DIAMOND_PASSWORD_RECOVERY_ENABLED?: string;
  DIAMOND_ID_RECOVERY_ENABLED?: string;
  RECOVERY_EDGE_LIMITER?: { limit(input: { key: string }): Promise<{ success: boolean }> };
}

function hexToBytes(value: string): Uint8Array | null {
  if (!/^[0-9a-f]{128}$/i.test(value)) return null;
  const bytes = new Uint8Array(value.length / 2);
  for (let index = 0; index < bytes.length; index += 1) bytes[index] = Number.parseInt(value.slice(index * 2, index * 2 + 2), 16);
  return bytes;
}
async function verifyDiscordRequest(request: Request, body: string, publicKeyHex: string): Promise<boolean> {
  const signature = hexToBytes(request.headers.get('X-Signature-Ed25519') ?? '');
  const timestamp = request.headers.get('X-Signature-Timestamp') ?? '';
  if (!signature || !/^\d{1,16}$/.test(timestamp)) return false;
  const seconds = Number(timestamp);
  if (!Number.isSafeInteger(seconds) || Math.abs(Date.now() / 1000 - seconds) > 300 || !/^[0-9a-f]{64}$/i.test(publicKeyHex)) return false;
  try {
    const keyBytes = Uint8Array.from(publicKeyHex.match(/.{2}/g)!, (part) => Number.parseInt(part, 16));
    const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'Ed25519' }, false, ['verify']);
    return await crypto.subtle.verify({ name: 'Ed25519' }, key, signature, new TextEncoder().encode(timestamp + body));
  } catch { return false; }
}
function discordEphemeral(content: string): Response {
  return Response.json({ type: 4, data: { content, flags: 64, allowed_mentions: { parse: [] } } }, { headers: { 'cache-control': 'no-store' } });
}
function createAuth(env: Env, trustedSignin: ReturnType<typeof createTrustedSignIn>, nativeFirst: ReturnType<typeof createNativeFirst>, qrSignin: ReturnType<typeof createQrSignIn>) {
  const recoverySender = env.DIAMOND_PASSWORD_RECOVERY_ENABLED === '1'
    ? createBrevoRecoverySender({ apiKey: env.BREVO_API_KEY, from: env.BREVO_VERIFICATION_FROM })
    : null;
  return betterAuth({
    database: env.DB,
    secret: env.BETTER_AUTH_SECRET,
    baseURL: env.APP_ORIGIN,
    // Always check the issuer session; a stale signed cache must not bypass
    // managed-device locking or revocation, including during flag rollback.
    session: {
      cookieCache: {
        enabled: false,
        maxAge: 60,
        strategy: 'compact',
      },
    },
    trustedOrigins: [env.APP_ORIGIN, ...(env.DIAMOND_NATIVE_FIRST_ENABLED==='1'?['https://diamondcloud.pages.dev']:[]), 'https://diamondchat.pages.dev', 'https://diamondsite.pages.dev', 'https://diamond-lounge.pages.dev', 'https://diamondlux.pages.dev'],
    disabledPaths: ['/token','/change-password','/set-password','/list-sessions','/revoke-session','/revoke-sessions','/revoke-other-sessions'],
    plugins: [
      trustedSignin.plugin,
      nativeFirst.plugin,
      qrSignin.plugin,
      username({ minUsernameLength: 3, maxUsernameLength: 32, usernameValidator: (value) => /^[A-Za-z0-9._-]+$/.test(value) }),
      jwt({ disableSettingJwtHeader: true }),
      oauthProvider({
        loginPage: '/sign-in',
        consentPage: '/consent',
        // OAuth provider also invokes authorization internally after a signed
        // login/signup request. Gate inside the provider, not only HTTP paths.
        // Native placeholders are always gated; ordinary legacy email verification
        // is a separate rollout policy, not implied by returning MFA.
        signup: { page: '/sign-in', shouldRedirect: async ({user}) => nativePlaceholder(user.email)
          ? !await nativeFirst.nativeVerified(user.id)
          : env.DIAMOND_OAUTH_REQUIRE_VERIFIED==='1' && !user.emailVerified },
        scopes: ['openid', 'profile', ...(env.DIAMOND_SITE_PROFILE_SCOPE_ENABLED==='1'?[PROFILE_SCOPE,...(env.DIAMOND_SITE_PROFILE_RENEWAL_ENABLED==='1'?[PROFILE_RENEWAL_SCOPE]:[])]:[])],
        requireOpenId: true,
        allowDynamicClientRegistration: false,
        codeExpiresIn: 300,
        accessTokenExpiresIn: 600,
        refreshTokenReuseInterval: 0,
        advertisedMetadata: {
          scopes_supported: ['openid', 'profile', ...(env.DIAMOND_SITE_PROFILE_SCOPE_ENABLED==='1'?[PROFILE_SCOPE,...(env.DIAMOND_SITE_PROFILE_RENEWAL_ENABLED==='1'?[PROFILE_RENEWAL_SCOPE]:[])]:[])],
          claims_supported: ['sub', 'iss', 'aud', 'exp', 'iat', 'sid', 'scope', 'azp', 'name', 'picture', 'given_name', 'family_name', 'preferred_username', 'https://diamondbot.pages.dev/claims/diamond_id', 'https://diamondbot.pages.dev/claims/diamond_device_verified', 'https://diamondbot.pages.dev/claims/diamond_account_verified'],
          token_endpoint_auth_methods_supported: ['none'],
        },
        customIdTokenClaims: async ({ user }) => {
          const native=await nativeFirst.nativeVerified(user.id);
          return {
            preferred_username: user.username || undefined,
            'https://diamondbot.pages.dev/claims/diamond_id': user.username || undefined,
            'https://diamondbot.pages.dev/claims/diamond_device_verified': native,
            'https://diamondbot.pages.dev/claims/diamond_account_verified': user.emailVerified === true || native,
          };
        },
        customUserInfoClaims: async ({ user, scopes }) => {
          if(!scopes.includes('profile'))return {};
          const native=await nativeFirst.nativeVerified(user.id);
          return {
            preferred_username: user.username || undefined,
            'https://diamondbot.pages.dev/claims/diamond_id': user.username || undefined,
            'https://diamondbot.pages.dev/claims/diamond_device_verified': native,
            'https://diamondbot.pages.dev/claims/diamond_account_verified': user.emailVerified === true || native,
          };
        },
      }),
    ],
    databaseHooks: {
      session: { create: { before: async session => { if(!await nativeFirst.beforeSession(session))await trustedSignin.beforeSession(session); } } },
      user: {
        create: {
          before: async (user) => {
            nativeFirst.checkUserCreate(user);
            if (typeof user.username !== 'string' || !/^[A-Za-z0-9._-]{3,32}$/.test(user.username)) {
              throw new APIError('BAD_REQUEST', {
                message: 'Every DIAMOND account must have a unique DIAMOND ID between 3 and 32 characters.',
              });
            }
            return { data: user };
          },
        },
      },
    },
    verification: { storeIdentifier: { default: 'plain', overrides: { 'reset-password:': 'hashed' } } },
    emailAndPassword: {
      enabled: true,
      minPasswordLength: 12,
      maxPasswordLength: 128,
      revokeSessionsOnPasswordReset: true,
      resetPasswordTokenExpiresIn: 600,
      ...(recoverySender ? {
        sendResetPassword: async ({ user, token }) => {
          await recoverySender({ user, token });
        }
      } : {}),

    },
    advanced: {
      ipAddress: {
        ipAddressHeaders: ['cf-connecting-ip'],
      },
    },
  });
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    try {
    const url = new URL(request.url);
    if(url.pathname==='/api/auth/get-session'&&await lockedDeviceCookie(request,env.DB,env.DIAMOND_MANAGED_DEVICE_SECRET))
      return Response.json({error:'DEVICE_LOCKED'},{status:423,headers:{'cache-control':'no-store'}});

    if (url.pathname === '/api/identity/recovery/id/request' || url.pathname === '/api/identity/recovery/id/capability') {
      const sender=env.DIAMOND_EMAIL_VERIFICATION_ENABLED==='1'?createBrevoIdRecoverySender({apiKey:env.BREVO_API_KEY,from:env.BREVO_VERIFICATION_FROM}):null;
      const resolveEmailAlias=createVerifiedEmailAliasLookup({db:env.DB,enabled:env.DIAMOND_EMAIL_ALIAS_ENABLED==='1',secret:env.DIAMOND_EMAIL_ALIAS_SECRET});
      return handleIdRecovery(request,{origin:env.APP_ORIGIN,db:env.DB,enabled:env.DIAMOND_ID_RECOVERY_ENABLED==='1',secret:env.DIAMOND_OTP_SECRET,send:sender,resolveEmailAlias,
        edgeLimit:env.RECOVERY_EDGE_LIMITER?(key:string)=>env.RECOVERY_EDGE_LIMITER!.limit({key}):undefined,
        ip:request.headers.get('cf-connecting-ip'),queue:typeof ctx?.waitUntil==='function'?(task:Promise<unknown>)=>ctx.waitUntil(task):undefined});
    }
    if (url.pathname === '/api/watch/catalog' && request.method === 'GET') {
      return Response.json(getWatchCatalog(), { headers: { 'cache-control': 'public, max-age=300' } });
    }

    if (url.pathname === '/api/health') {
      return Response.json({ ok: true, service: 'diamond-bot-api' }, {
        headers: {
          'cache-control': 'no-store',
          'access-control-allow-origin': '*',
          'access-control-allow-methods': 'GET, OPTIONS',
        },
      });
    }

    if (url.pathname === '/api/ready') {
      if (request.method !== 'GET') return new Response('Method not allowed', { status: 405, headers: { allow: 'GET' } });
      const readinessCacheKey = new Request('https://diamondbot-cache.internal/api/ready');
      try {
        const cached = await caches.default.match(readinessCacheKey);
        if (cached) return cached;
      } catch {
        // Cache is optional; the readiness checks remain authoritative.
      }
      try {
        const tableResult = await env.DB.prepare(
          "SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('user','session','account','verification','jwks','oauthClient','oauthResource','oauthClientResource','oauthRefreshToken','oauthAccessToken','oauthConsent','oauthClientAssertion')",
        ).all<{ name: string }>();
        const availableTables = new Set(tableResult.results.map((row) => row.name));
        const requiredTables = ['user', 'session', 'account', 'verification', 'jwks', 'oauthClient', 'oauthResource', 'oauthClientResource', 'oauthRefreshToken', 'oauthAccessToken', 'oauthConsent', 'oauthClientAssertion'];
        if (requiredTables.some((name) => !availableTables.has(name))) {
          return Response.json({ ready: false, service: 'diamond-bot-api', reason: 'identity_schema_incomplete' }, {
            status: 503, headers: { 'cache-control': 'no-store' },
          });
        }
        const clients = await env.DB.prepare(
          'SELECT COUNT(*) AS count FROM oauthClient WHERE disabled = 0 AND clientId IN (?, ?, ?, ?)',
        ).bind(
          'BHmD7n2Hj6lutrs6rDHs9p8TIQTmGWx3',
          'xmc1CgdM5IByyuwAOFKOLPmvH6eBiyhc',
          '2zX1FarFbtg1dn5mgru4acm0cFGOSXvn',
          'QJABHzWBTzeyHTSd4aXgZ0uLcJXSNS3h',
        ).first<{ count: number }>();
        if (Number(clients?.count ?? 0) !== 4) {
          return Response.json({ ready: false, service: 'diamond-bot-api', reason: 'first_party_clients_incomplete' }, {
            status: 503, headers: { 'cache-control': 'no-store' },
          });
        }
        const keys = await env.DB.prepare('SELECT COUNT(*) AS count FROM jwks').first<{ count: number }>();
        if (Number(keys?.count ?? 0) < 1) {
          return Response.json({ ready: false, service: 'diamond-bot-api', reason: 'identity_signing_keys_missing' }, {
            status: 503, headers: { 'cache-control': 'no-store' },
          });
        }
        const response = Response.json({ ready: true, service: 'diamond-bot-api', identity: 'ready' }, {
          headers: { 'cache-control': 'public, max-age=15' },
        });
        try { await caches.default.put(readinessCacheKey, response.clone()); } catch {
          // A cache failure must not change a healthy readiness response.
        }
        return response;
      } catch (error) {
        const detail = error instanceof Error ? `${error.name}: ${error.message}` : String(error);
        if (/D1_ERROR/i.test(detail) && /(daily row read limit|free tier)/i.test(detail)) {
          const now = new Date();
          const resetAt = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1));
          const retryAfter = Math.max(1, Math.ceil((resetAt.getTime() - now.getTime()) / 1000));
          return Response.json({
            ready: false,
            service: 'diamond-bot-api',
            reason: 'database_daily_limit',
            retry_at: resetAt.toISOString(),
          }, {
            status: 503,
            headers: { 'cache-control': 'no-store', 'retry-after': String(retryAfter) },
          });
        }
        return Response.json({ ready: false, service: 'diamond-bot-api', reason: 'identity_database_unavailable' }, {
          status: 503, headers: { 'cache-control': 'no-store' },
        });
      }
    }

    if (url.pathname === '/api/discord/interactions') {
      if (request.method !== 'POST') return new Response('Method not allowed', { status: 405 });
      if (!env.DISCORD_PUBLIC_KEY) return Response.json({ error: 'DISCORD_NOT_CONFIGURED' }, { status: 503 });
      const rawBody = await request.text();
      if (!await verifyDiscordRequest(request, rawBody, env.DISCORD_PUBLIC_KEY)) return new Response('Invalid request signature', { status: 401 });
      let interaction: { type?: number; data?: { name?: string; options?: Array<{ name?: string; type?: number }> } };
      try { interaction = JSON.parse(rawBody) as typeof interaction; } catch { return new Response('Invalid JSON', { status: 400 }); }
      if (interaction.type === 1) return Response.json({ type: 1 }, { headers: { 'cache-control': 'no-store' } });
      if (interaction.type !== 2 || interaction.data?.name !== 'diamond') return discordEphemeral('Unknown Diamond Bot command. Try /diamond help.');
      const subcommand = interaction.data.options?.find((option) => option.type === 1)?.name ?? 'help';
      const website = env.APP_ORIGIN.replace(/\/$/, '');
      if (subcommand === 'status') return discordEphemeral('💎 DIAMOND API is responding.\\nWebsite: ' + website);
      if (subcommand === 'website') return discordEphemeral('Open DIAMOND: ' + website);
      if (subcommand === 'watch-catalog') {
        const catalog = getWatchCatalog();
        const featured = catalog.featured.map((item) => '• ' + item.title).join('\\n') || '• No seasonal collection featured today.';
        const celebrations = catalog.celebrations.map((item) => '• ' + item.title + ' — ' + (item.active ? 'active today' : 'May 18')).join('\\n');
        return discordEphemeral(['💎 **DIAMOND Watch — ' + catalog.season + '**', '**Featured collections**', featured, '', '**Celebrations**', celebrations, '', 'Catalog collections are categories; movie playback requires an authorized video source.'].join('\\n'));
      }
      return discordEphemeral(['💎 **DIAMOND commands**', '/diamond status — check the API.', '/diamond website — open the platform.', '/diamond watch-catalog — seasonal collections and celebrations.', '/diamond help — show this help.'].join('\\n'));
    }
    const widgetResponse = await handleWidgetRoutes(request, env);
    if (widgetResponse) return widgetResponse;

    const loungeResponse = await handleLoungeRoutes(request, env);
    if (loungeResponse) return loungeResponse;

    // Throttle every staged identity path before account lookup or D1 reads,
    // including direct plugin endpoints. No production binding = unavailable.
    const backupSigninSender=env.DIAMOND_BACKUP_SIGNIN_ENABLED==='1'&&env.DIAMOND_EMAIL_VERIFICATION_ENABLED==='1'?createBrevoBackupSigninSender({apiKey:env.BREVO_API_KEY,from:env.BREVO_VERIFICATION_FROM}):null;
    if(url.pathname==='/api/identity/sign-in-capability') {
      const headers={'cache-control':'no-store'};
      if(request.method!=='GET')return Response.json({error:'METHOD_NOT_ALLOWED'},{status:405,headers});
      if(env.DIAMOND_TRUSTED_SIGNIN_ENABLED!=='1')return Response.json({trustedSignInEnabled:false},{headers});
      if(typeof env.DIAMOND_TRUSTED_SIGNIN_SECRET!=='string'||env.DIAMOND_TRUSTED_SIGNIN_SECRET.length<32||typeof env.DIAMOND_TRUSTED_SIGNIN_RATE_LIMITER?.limit!=='function')return Response.json({error:'VERIFICATION_UNAVAILABLE'},{status:503,headers});
      return Response.json({trustedSignInEnabled:true,additiveTrustEnabled:true,backupSignInEnabled:!!backupSigninSender},{headers});
    }
    const stagedIdentityPath = /^\/api\/identity\/(sign-in\/(start|confirm|backup\/(start|confirm))|sign-in-requests(?:\/decision)?|trusted-device(?:\/.*)?|device-(subscribe|unsubscribe))$/.test(url.pathname)
      || /^\/api\/auth\/diamond-sign-in\//.test(url.pathname);
    if(stagedIdentityPath && env.DIAMOND_TRUSTED_SIGNIN_ENABLED==='1') {
      const ip=request.headers.get('cf-connecting-ip');
      if(!ip || ip.length>64 || !env.DIAMOND_TRUSTED_SIGNIN_RATE_LIMITER) return Response.json({error:'VERIFICATION_UNAVAILABLE'},{status:503,headers:{'cache-control':'no-store'}});
      const lane=url.pathname==='/api/identity/sign-in-requests'?'inbox':url.pathname==='/api/identity/trusted-device'&&request.method==='GET'?'state':'auth';
      const limited=await env.DIAMOND_TRUSTED_SIGNIN_RATE_LIMITER.limit({key:ip+':'+lane});
      if(!limited.success) return Response.json({error:'TRY_LATER'},{status:429,headers:{'cache-control':'no-store'}});
    }
    const qrPath=/^\/api\/identity\/qr\/(start|status|inspect|approve\/(options|confirm)|deny|redeem|cancel)$/.test(url.pathname)||url.pathname==='/api/auth/diamond-qr/redeem';
    const qrConfigured=env.DIAMOND_QR_SIGNIN_ENABLED==='1'&&qrSecretReady(env.DIAMOND_QR_SIGNIN_SECRET)&&typeof env.DIAMOND_QR_EDGE_LIMITER?.limit==='function'
      &&env.DIAMOND_NATIVE_FIRST_ENABLED==='1'&&typeof env.DIAMOND_NATIVE_FIRST_SECRET==='string'&&env.DIAMOND_NATIVE_FIRST_SECRET.length>=32&&typeof env.DIAMOND_NATIVE_FIRST_RATE_LIMITER?.limit==='function'
      &&env.DIAMOND_TRUSTED_SIGNIN_ENABLED==='1'&&typeof env.DIAMOND_TRUSTED_SIGNIN_SECRET==='string'&&env.DIAMOND_TRUSTED_SIGNIN_SECRET.length>=32&&typeof env.DIAMOND_TRUSTED_SIGNIN_RATE_LIMITER?.limit==='function';
    if(url.pathname==='/api/identity/qr-capability'){
      if(request.method!=='GET')return Response.json({error:'METHOD_NOT_ALLOWED'},{status:405,headers:{'cache-control':'no-store'}});
      if(env.DIAMOND_QR_SIGNIN_ENABLED!=='1')return Response.json({qrEnabled:false},{headers:{'cache-control':'no-store'}});
      if(!qrConfigured)return Response.json({error:'QR_UNAVAILABLE'},{status:503,headers:{'cache-control':'no-store'}});
      return Response.json({qrEnabled:true,additiveTrustEnabled:true},{headers:{'cache-control':'no-store'}});
    }
    if(qrPath){
      if(!qrConfigured)return Response.json({error:'QR_UNAVAILABLE'},{status:503,headers:{'cache-control':'no-store'}});
      const ip=request.headers.get('cf-connecting-ip');
      if(!ip||ip.length>64)return Response.json({error:'QR_UNAVAILABLE'},{status:503,headers:{'cache-control':'no-store'}});
      if(!(await env.DIAMOND_QR_EDGE_LIMITER!.limit({key:ip})).success)return Response.json({error:'TRY_LATER'},{status:429,headers:{'cache-control':'no-store'}});
    }
    const legacyQrPath=/^\/api\/identity\/legacy-qr\/(status|enroll\/(start|confirm)|registration-options|register-passkey|assertion-options|verify-passkey|revoke)$/.test(url.pathname);
    const legacyQrSender=env.DIAMOND_LEGACY_QR_ENROLLMENT_ENABLED==='1'&&env.DIAMOND_EMAIL_VERIFICATION_ENABLED==='1'?createLegacyQrSender({apiKey:env.BREVO_API_KEY,from:env.BREVO_VERIFICATION_FROM}):null;
    const legacyQrConfigured=env.DIAMOND_LEGACY_QR_ENROLLMENT_ENABLED==='1'&&qrConfigured&&legacyQrSecretReady(env.DIAMOND_LEGACY_QR_SECRET)&&typeof env.DIAMOND_LEGACY_QR_EDGE_LIMITER?.limit==='function';
    if(url.pathname==='/api/identity/legacy-qr/capability'){
      if(request.method!=='GET')return Response.json({error:'METHOD_NOT_ALLOWED'},{status:405,headers:{'cache-control':'no-store'}});
      if(env.DIAMOND_LEGACY_QR_ENROLLMENT_ENABLED!=='1')return Response.json({legacyQrEnabled:false},{headers:{'cache-control':'no-store'}});
      if(!legacyQrConfigured||!legacyQrSender)return Response.json({error:'LEGACY_QR_UNAVAILABLE'},{status:503,headers:{'cache-control':'no-store'}});
      return Response.json({legacyQrEnabled:true},{headers:{'cache-control':'no-store'}});
    }
    if(legacyQrPath){
      if(!legacyQrConfigured)return Response.json({error:'LEGACY_QR_UNAVAILABLE'},{status:503,headers:{'cache-control':'no-store'}});
      const ip=request.headers.get('cf-connecting-ip');
      if(!ip||ip.length>64)return Response.json({error:'LEGACY_QR_UNAVAILABLE'},{status:503,headers:{'cache-control':'no-store'}});
      if(!(await env.DIAMOND_LEGACY_QR_EDGE_LIMITER!.limit({key:ip})).success)return Response.json({error:'TRY_LATER'},{status:429,headers:{'cache-control':'no-store'}});
    }
    const legacyQr=createLegacyQr({db:env.DB,enabled:legacyQrConfigured,secret:env.DIAMOND_LEGACY_QR_SECRET,send:legacyQrSender});
    const nativePath=/^\/api\/identity\/native-first\/(start|resume|status|security-notice|cancel|registration-options|register-passkey|assertion-options|verify-passkey|activation-code|activate|return\/(start|verify)|recovery\/(start|registration-options|register-passkey|assertion-options|verify-passkey|complete))$/.test(url.pathname) || /^\/api\/auth\/diamond-native\//.test(url.pathname);
    if(url.pathname==='/api/identity/native-first-capability') {
      if(request.method!=='GET')return Response.json({error:'METHOD_NOT_ALLOWED'},{status:405,headers:{'cache-control':'no-store'}});
      if(env.DIAMOND_NATIVE_FIRST_ENABLED!=='1')return Response.json({nativeFirstEnabled:false},{headers:{'cache-control':'no-store'}});
      if(typeof env.DIAMOND_NATIVE_FIRST_SECRET!=='string'||env.DIAMOND_NATIVE_FIRST_SECRET.length<32||typeof env.DIAMOND_NATIVE_FIRST_RATE_LIMITER?.limit!=='function'||env.DIAMOND_TRUSTED_SIGNIN_ENABLED!=='1'||typeof env.DIAMOND_TRUSTED_SIGNIN_SECRET!=='string'||env.DIAMOND_TRUSTED_SIGNIN_SECRET.length<32||typeof env.DIAMOND_TRUSTED_SIGNIN_RATE_LIMITER?.limit!=='function')return Response.json({error:'NATIVE_SIGNUP_UNAVAILABLE'},{status:503,headers:{'cache-control':'no-store'}});
      return Response.json({nativeFirstEnabled:true},{headers:{'cache-control':'no-store'}});
    }
    if(nativePath&&env.DIAMOND_NATIVE_FIRST_ENABLED==='1'){
      const ip=request.headers.get('cf-connecting-ip');
      if(!ip||ip.length>64||!env.DIAMOND_NATIVE_FIRST_RATE_LIMITER)return Response.json({error:'NATIVE_SIGNUP_UNAVAILABLE'},{status:503,headers:{'cache-control':'no-store'}});
      const limited=await env.DIAMOND_NATIVE_FIRST_RATE_LIMITER.limit({key:ip});
      if(!limited.success)return Response.json({error:'TRY_LATER'},{status:429,headers:{'cache-control':'no-store'}});
    }
    const internalMailPath=/^\/api\/identity\/mail\/(session|mailboxes|messages|messages\/[a-f0-9-]{36}(?:\/(body|send))?|drafts|drafts\/[a-f0-9-]{36})$/i.test(url.pathname);
    if(url.pathname.startsWith('/api/identity/mail/')&&!internalMailPath)return Response.json({error:'NOT_FOUND'},{status:404,headers:{'cache-control':'no-store'}});
    if(internalMailPath){
      if(env.DIAMOND_INTERNAL_MAIL_ENABLED!=='1'||!env.MAIL_DB||env.MAIL_DB===env.DB||!mailKeyReady(env.DIAMOND_MAIL_SECRET)||typeof env.DIAMOND_MAIL_EDGE_LIMITER?.limit!=='function')return Response.json({error:'MAIL_UNAVAILABLE'},{status:503,headers:{'cache-control':'no-store'}});
      const ip=request.headers.get('cf-connecting-ip');
      if(!ip||ip.length>64)return Response.json({error:'MAIL_UNAVAILABLE'},{status:503,headers:{'cache-control':'no-store'}});
      if(!(await env.DIAMOND_MAIL_EDGE_LIMITER.limit({key:ip})).success)return Response.json({error:'TRY_LATER'},{status:429,headers:{'cache-control':'no-store'}});
    }
    if(url.pathname.startsWith('/api/identity/account/')&&(env.DIAMOND_ACCOUNT_SETTINGS_ENABLED==='1'||env.DIAMOND_EMAIL_ALIAS_ENABLED==='1'||env.DIAMOND_MANAGED_DEVICES_ENABLED==='1'||url.pathname.startsWith('/api/identity/account/devices'))){
      const ip=request.headers.get('cf-connecting-ip');
      if(!ip||ip.length>64||typeof env.DIAMOND_ACCOUNT_SETTINGS_EDGE_LIMITER?.limit!=='function')return Response.json({error:'ACCOUNT_SETTINGS_UNAVAILABLE'},{status:503,headers:{'cache-control':'no-store'}});
      const lane=request.method==='GET'?'read':'write';
      if(!(await env.DIAMOND_ACCOUNT_SETTINGS_EDGE_LIMITER.limit({key:ip+':'+lane})).success)return Response.json({error:'TRY_LATER'},{status:429,headers:{'cache-control':'no-store'}});
    }
    const resolveEmailAlias=createVerifiedEmailAliasLookup({db:env.DB,enabled:env.DIAMOND_EMAIL_ALIAS_ENABLED==='1',secret:env.DIAMOND_EMAIL_ALIAS_SECRET});
    const nativeFirst=createNativeFirst({db:env.DB,resolveEmailAlias,fullIdRequired:env.DIAMOND_FULL_ID_REQUIRED==='1',onboardingEnabled:env.DIAMOND_NATIVE_ONBOARDING_ENABLED==='1',enabled:env.DIAMOND_NATIVE_FIRST_ENABLED==='1'&&env.DIAMOND_TRUSTED_SIGNIN_ENABLED==='1'&&typeof env.DIAMOND_TRUSTED_SIGNIN_SECRET==='string'&&env.DIAMOND_TRUSTED_SIGNIN_SECRET.length>=32&&typeof env.DIAMOND_TRUSTED_SIGNIN_RATE_LIMITER?.limit==='function',secret:env.DIAMOND_NATIVE_FIRST_SECRET,authOrigin:env.APP_ORIGIN});
    const trustedPush = createTrustedSigninPush({db:env.DB,nativeEnabled:env.DIAMOND_NATIVE_FIRST_ENABLED==='1',
      enabled:env.DIAMOND_TRUSTED_SIGNIN_ENABLED==='1' && env.DIAMOND_TRUSTED_PUSH_ENABLED==='1',
      vapidPrivateJwk:env.DIAMOND_TRUSTED_PUSH_VAPID_PRIVATE_JWK,
      vapidSubject:env.DIAMOND_TRUSTED_PUSH_VAPID_SUBJECT,
    });
    const trustedSignin = createTrustedSignIn({networkLocation:coarseSignInLocation((request as Request & {cf?: unknown}).cf),resolveEmailAlias,fullIdRequired:env.DIAMOND_FULL_ID_REQUIRED==='1',nativeVerified:nativeFirst.nativeVerified,legacyQrVerified:async uid=>!!await legacyQr.credentialFor(uid),push:trustedPush,queue:typeof ctx?.waitUntil==='function' ? (task:Promise<unknown>)=>ctx.waitUntil(task) : undefined,db:env.DB,origin:env.APP_ORIGIN,
      enabled:env.DIAMOND_TRUSTED_SIGNIN_ENABLED==='1',secret:env.DIAMOND_TRUSTED_SIGNIN_SECRET,backupSend:backupSigninSender,
      send:env.DIAMOND_EMAIL_VERIFICATION_ENABLED==='1' ? createBrevoVerificationSender({apiKey:env.BREVO_API_KEY,from:env.BREVO_VERIFICATION_FROM}) : null,
    });
    const qrSignin=createQrSignIn({db:env.DB,enabled:qrConfigured,secret:env.DIAMOND_QR_SIGNIN_SECRET,nativeVerified:nativeFirst.nativeVerified,legacyCredentialFor:legacyQr.credentialFor,issueQrSession:trustedSignin.issueQrSession});
    const auth=createAuth(env,trustedSignin,nativeFirst,qrSignin);
    if(legacyQrPath)return legacyQr.handle(request,auth);
    if(qrPath){
      if(url.pathname.endsWith('/redeem')){
        const forwarded=new URL(request.url);forwarded.pathname='/api/auth/diamond-qr/redeem';
        const response=await auth.handler(new Request(forwarded,request));const headers=new Headers(response.headers);headers.set('cache-control','no-store');return new Response(response.body,{status:response.status,statusText:response.statusText,headers});
      }
      return qrSignin.handle(request,()=>auth.api.getSession({headers:request.headers,query:{disableCookieCache:true}}));
    }
    if(internalMailPath) {
      const mail=createInternalMail({db:env.MAIL_DB,identityDb:env.DB,enabled:env.DIAMOND_INTERNAL_MAIL_ENABLED==='1',secret:env.DIAMOND_MAIL_SECRET,nativeVerified:nativeFirst.nativeVerified});
      return mail.handle(request,()=>auth.api.getSession({headers:request.headers,query:{disableCookieCache:true}}));
    }
    if(nativePath) {
      if(/^\/api\/auth\/diamond-native\//.test(url.pathname)) {
        const response=await auth.handler(request);const headers=new Headers(response.headers);headers.set('cache-control','no-store');return new Response(response.body,{status:response.status,headers});
      }
      if(/\/native-first\/(activate|return\/(start|verify)|recovery\/.*)$/.test(url.pathname)){
        const forwarded=new URL(request.url);forwarded.pathname=url.pathname.replace('/api/identity/native-first/','/api/auth/diamond-native/');
        const response=await auth.handler(new Request(forwarded,request));const headers=new Headers(response.headers);headers.set('cache-control','no-store');return new Response(response.body,{status:response.status,headers});
      }
      return nativeFirst.handle(request,auth);
    }
    // Ordinary application endpoints must not accept a native provisional
    // account even if a raw internal session cookie were somehow presented.
    if(request.headers.get('cookie')?.includes('better-auth.session_token=')) {
      const ordinary=await auth.api.getSession({headers:request.headers,query:{disableCookieCache:true}});
      if(nativePlaceholder(ordinary?.user?.email)&&!await nativeFirst.nativeVerified(ordinary.user.id))return Response.json({error:'NATIVE_DEVICE_PROOF_REQUIRED'},{status:403,headers:{'cache-control':'no-store'}});
    }
    if (url.pathname === '/api/identity/account/email' || url.pathname.startsWith('/api/identity/account/email/')) {
      const authContext=await auth.$context;
      return handleEmailAlias(request,{origin:env.APP_ORIGIN,db:env.DB,enabled:env.DIAMOND_EMAIL_ALIAS_ENABLED==='1',secret:env.DIAMOND_EMAIL_ALIAS_SECRET,
        send:env.DIAMOND_EMAIL_VERIFICATION_ENABLED==='1'?createBrevoEmailAliasSender({apiKey:env.BREVO_API_KEY,from:env.BREVO_VERIFICATION_FROM}):null,
        getSession:()=>auth.api.getSession({headers:request.headers,query:{disableCookieCache:true}}),password:authContext.password,nativeVerified:nativeFirst.nativeVerified});
    }
    if (url.pathname === '/api/identity/account/devices' || /^\/api\/identity\/account\/devices\/(remove|lock|unlock|rename)$/.test(url.pathname)) {
      const authContext=await auth.$context;
      return handleManagedDevices(request,{origin:env.APP_ORIGIN,db:env.DB,enabled:env.DIAMOND_MANAGED_DEVICES_ENABLED==='1',secret:env.DIAMOND_MANAGED_DEVICE_SECRET,
        getSession:()=>auth.api.getSession({headers:request.headers,query:{disableCookieCache:true}}),password:authContext.password,nativeVerified:nativeFirst.nativeVerified});
    }
    if (url.pathname.startsWith('/api/identity/account/')) {
      const authContext=await auth.$context;
      return handleAccountSettings(request,{origin:env.APP_ORIGIN,db:env.DB,enabled:env.DIAMOND_ACCOUNT_SETTINGS_ENABLED==="1",secret:env.DIAMOND_ACCOUNT_SETTINGS_SECRET,
        getSession:()=>auth.api.getSession({headers:request.headers,query:{disableCookieCache:true}}),password:authContext.password,nativeVerified:nativeFirst.nativeVerified});
    }
    const profileScope={enabled:env.DIAMOND_SITE_PROFILE_SCOPE_ENABLED==='1',renewalEnabled:env.DIAMOND_SITE_PROFILE_RENEWAL_ENABLED==='1',db:env.DB,origin:env.APP_ORIGIN,nativeVerified:nativeFirst.nativeVerified};
    if (url.pathname === '/api/identity/scoped-profile-photo') return handleScopedProfilePhoto(request,profileScope);
    if (url.pathname === '/api/identity/scoped-profile-account') return handleScopedProfileAccount(request,profileScope);
    if (url.pathname === '/api/identity/scoped-profile-revoke') return handleScopedProfileRevoke(request,profileScope);
    if (request.method==='POST'&&url.pathname.startsWith('/api/auth/')) {
      const guarded=await guardProfileRefresh(request,{enabled:profileScope.enabled&&profileScope.renewalEnabled,db:env.DB,nativeVerified:nativeFirst.nativeVerified,handle:(r:Request)=>auth.handler(r)});
      if(guarded)return guarded;
    }
    if (url.pathname === '/api/identity/profile-photo') {
      return handleProfilePhoto(request, { origin: env.APP_ORIGIN, db: env.DB,
        getSession: () => auth.api.getSession({ headers: request.headers, query: { disableCookieCache: true } }),
      });
    }
    const noStoreIdentity = async (r:Request) => {
      const response=await auth.handler(r);
      const headers=new Headers(response.headers);headers.set('cache-control','no-store');
      return new Response(response.body,{status:response.status,statusText:response.statusText,headers});
    };
    if(/^\/api\/auth\/diamond-sign-in\//.test(url.pathname)) return noStoreIdentity(request);
    if (/^\/api\/identity\/trusted-device\/recovery\/(start|confirm|complete)$/.test(url.pathname)) {
      const forwarded=new URL(request.url);
      forwarded.pathname=url.pathname.replace('/api/identity/trusted-device/recovery/','/api/auth/diamond-sign-in/recovery/');
      return noStoreIdentity(new Request(forwarded,request));
    }
    if (/^\/api\/identity\/sign-in\/(start|confirm|backup\/(start|confirm))$/.test(url.pathname)) {
      const forwarded = new URL(request.url);
      forwarded.pathname = url.pathname.replace('/api/identity/sign-in/', '/api/auth/diamond-sign-in/');
      return noStoreIdentity(new Request(forwarded,request));
    }
    if (['/api/identity/trusted-device','/api/identity/sign-in-requests','/api/identity/sign-in-requests/decision','/api/identity/trusted-device/enroll/request','/api/identity/trusted-device/enroll/confirm','/api/identity/device-subscribe','/api/identity/device-unsubscribe'].includes(url.pathname)) {
      return trustedSignin.handle(request,()=>auth.api.getSession({headers:request.headers,query:{disableCookieCache:true}}));
    }
    if(/^\/api\/auth\/oauth2\/(authorize|consent|continue)\/?$/.test(url.pathname)) {
      const session=await auth.api.getSession({headers:request.headers,query:{disableCookieCache:true}});
      if(session && (nativePlaceholder(session.user.email)?!await nativeFirst.nativeVerified(session.user.id):env.DIAMOND_OAUTH_REQUIRE_VERIFIED==='1'&&!session.user.emailVerified)) return Response.json({error:'VERIFIED_SESSION_REQUIRED'},{status:403,headers:{'cache-control':'no-store'}});
    }
    if (url.pathname === '/api/identity/recovery/request' || url.pathname === '/api/identity/recovery/reset') {
      const recoverySender = env.DIAMOND_PASSWORD_RECOVERY_ENABLED === '1'
        ? createBrevoRecoverySender({ apiKey: env.BREVO_API_KEY, from: env.BREVO_VERIFICATION_FROM })
        : null;
      return handleIdentityRecovery(request, {
        origin: env.APP_ORIGIN, db: env.DB, secret: env.DIAMOND_OTP_SECRET, enabled: Boolean(recoverySender),
        edgeLimit: env.RECOVERY_EDGE_LIMITER ? (key: string) => env.RECOVERY_EDGE_LIMITER!.limit({ key }) : undefined,
        ip: request.headers.get('CF-Connecting-IP'),
        queue: (promise: Promise<unknown>) => ctx.waitUntil(promise),
        issueReset: (body: { email: string }) => auth.api.requestPasswordReset({ body, headers: request.headers }),
        resetPassword: (body: { token: string, newPassword: string }) => auth.api.resetPassword({ body, headers: request.headers }),
      });
    }
    if (url.pathname === '/api/auth/request-password-reset' || url.pathname === '/api/auth/reset-password' || url.pathname.startsWith('/api/auth/reset-password/')) {
      return Response.json({error:'USE_DIAMOND_CLOUD_RECOVERY'},{status:404,headers:{'cache-control':'no-store'}});
    }
    if (url.pathname === '/api/identity/email-verification/request' || url.pathname === '/api/identity/email-verification/confirm') {
      const send = env.DIAMOND_EMAIL_VERIFICATION_ENABLED === '1'
        ? createBrevoVerificationSender({ apiKey: env.BREVO_API_KEY, from: env.BREVO_VERIFICATION_FROM })
        : null;
      return handleEmailVerification(request, { origin: env.APP_ORIGIN, db: env.DB,
        secret: env.DIAMOND_OTP_SECRET,
        send,
        getSession: async () => {
          const session=await auth.api.getSession({headers:request.headers,query:{disableCookieCache:true}});
          return nativePlaceholder(session?.user?.email)?null:session;
        },
      });
    }
    if (url.pathname === '/api/identity/claim-id') {
      return claimLegacyId(request, {
        origin: env.APP_ORIGIN,
        getSession: () => auth.api.getSession({ headers: request.headers, query: { disableCookieCache: true } }),
        db: env.DB,
      });
    }
    if (url.pathname === '/api/identity/consent-info' && request.method === 'GET') {
      const params = url.searchParams;
      const signedKeys = new Set(['sig', 'ba_param', ...params.getAll('ba_param')]);
      const signedQuery = new URLSearchParams([...params].filter(([key]) => signedKeys.has(key))).toString();
      const { secret } = await auth.$context;
      if (!await verifyOAuthQueryParams(signedQuery, secret)) {
        return Response.json({ error: 'INVALID_OAUTH_REQUEST' }, { status: 400, headers: { 'cache-control': 'no-store' } });
      }
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) return Response.json({ error: 'UNAUTHORIZED' }, { status: 401, headers: { 'cache-control': 'no-store' } });
      const clientId = params.get('client_id');
      const redirectUri = params.get('redirect_uri');
      if (!clientId || !redirectUri) return Response.json({ error: 'INVALID_OAUTH_REQUEST' }, { status: 400 });
      let client;
      try {
        client = await auth.api.getOAuthClientPublic({ query: { client_id: clientId }, headers: request.headers });
      } catch {
        return Response.json({ error: 'UNKNOWN_OAUTH_CLIENT' }, { status: 404, headers: { 'cache-control': 'no-store' } });
      }
      let destination = redirectUri;
      try { destination = new URL(redirectUri).host || redirectUri; } catch { /* native app URI: show the full registered URI */ }
      const publicClient = client.client || client;
      return Response.json({
        clientName: publicClient.name || publicClient.clientName || publicClient.client_name || 'Connected application',
        clientWebsite: publicClient.uri || publicClient.clientUri || publicClient.client_uri || null,
        destination,
        scopes: (params.get('scope') || '').split(/\s+/).filter(Boolean),
      }, { headers: { 'cache-control': 'no-store' } });
    }
    const siteResponse = await handleSiteRoutes(request, env.DB, async () => {
      const session = await auth.api.getSession({ headers: request.headers });
      return session?.user.id ?? null;
    });
    if (siteResponse) return siteResponse;
    if (url.pathname.startsWith('/api/auth/')) {
      const origin = request.headers.get('Origin') ?? '';
      const allowedOrigins = new Set([
        env.APP_ORIGIN,
        'https://diamondchat.pages.dev',
        'https://diamondsite.pages.dev',
        'https://diamond-lounge.pages.dev',
        'https://diamondlux.pages.dev',
      ]);
      if (request.method === 'OPTIONS') {
        if (!allowedOrigins.has(origin)) return new Response(null, { status: 403 });
        return new Response(null, {
          status: 204,
          headers: {
            'access-control-allow-origin': origin,
            'access-control-allow-methods': 'GET, POST, OPTIONS',
            'access-control-allow-headers': 'Authorization, Content-Type',
            'access-control-max-age': '86400',
            'vary': 'Origin',
          },
        });
      }
      const prepared=await preparePublicPasswordSignIn(request,{requireFull:env.DIAMOND_FULL_ID_REQUIRED==='1'});
      const response = prepared.response??await auth.handler(prepared.request!);
      if (!allowedOrigins.has(origin)) return response;
      const headers = new Headers(response.headers);
      headers.set('access-control-allow-origin', origin);
      headers.set('access-control-allow-methods', 'GET, POST, OPTIONS');
      headers.set('access-control-allow-headers', 'Authorization, Content-Type');
      headers.append('vary', 'Origin');
      return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
    }

    const musicTracksPath = url.pathname === '/api/music/tracks';
    if (musicTracksPath && (request.method === 'GET' || request.method === 'POST')) {
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) return Response.json({ error: 'UNAUTHORIZED' }, { status: 401 });
      if (request.method === 'GET') {
        const result = await env.DB.prepare('SELECT id, title, artist, audio_url, created_at FROM music_tracks WHERE user_id = ? ORDER BY created_at DESC').bind(session.user.id).all();
        return Response.json({ tracks: result.results }, { headers: { 'cache-control': 'no-store' } });
      }
      let payload: { title?: unknown; artist?: unknown; audio_url?: unknown };
      try { payload = await request.json() as typeof payload; } catch { return Response.json({ error: 'INVALID_JSON' }, { status: 400 }); }
      const title = typeof payload.title === 'string' ? payload.title.trim() : '';
      const artist = typeof payload.artist === 'string' ? payload.artist.trim() : '';
      let audioUrl: URL;
      try { audioUrl = new URL(typeof payload.audio_url === 'string' ? payload.audio_url : ''); } catch { return Response.json({ error: 'INVALID_AUDIO_URL' }, { status: 400 }); }
      if (!title || title.length > 100 || artist.length > 100 || audioUrl.protocol !== 'https:' || audioUrl.username || audioUrl.password) return Response.json({ error: 'INVALID_AUDIO_URL', message: 'Provide a title and a direct HTTPS audio URL.' }, { status: 400 });
      const id = crypto.randomUUID();
      await env.DB.prepare('INSERT INTO music_tracks (id, user_id, title, artist, audio_url) VALUES (?, ?, ?, ?, ?)').bind(id, session.user.id, title, artist, audioUrl.toString()).run();
      return Response.json({ track: { id, title, artist, audio_url: audioUrl.toString(), created_at: new Date().toISOString() } }, { status: 201, headers: { 'cache-control': 'no-store' } });
    }

    const musicPlaylistsPath = url.pathname === '/api/music/playlists';
    if (musicPlaylistsPath && (request.method === 'GET' || request.method === 'POST')) {
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) return Response.json({ error: 'UNAUTHORIZED' }, { status: 401 });
      if (request.method === 'GET') {
        const result = await env.DB.prepare('SELECT id, name, created_at FROM music_playlists WHERE user_id = ? ORDER BY created_at DESC').bind(session.user.id).all();
        return Response.json({ playlists: result.results }, { headers: { 'cache-control': 'no-store' } });
      }
      let payload: { name?: unknown };
      try { payload = await request.json() as typeof payload; } catch { return Response.json({ error: 'INVALID_JSON' }, { status: 400 }); }
      const name = typeof payload.name === 'string' ? payload.name.trim() : '';
      if (!name || name.length > 60) return Response.json({ error: 'INVALID_PLAYLIST_NAME' }, { status: 400 });
      const id = crypto.randomUUID();
      await env.DB.prepare('INSERT INTO music_playlists (id, user_id, name) VALUES (?, ?, ?)').bind(id, session.user.id, name).run();
      return Response.json({ playlist: { id, name, created_at: new Date().toISOString() } }, { status: 201, headers: { 'cache-control': 'no-store' } });
    }

    const playlistTracksMatch = url.pathname.match(/^\/api\/music\/playlists\/([^/]+)\/tracks$/);
    if (playlistTracksMatch && (request.method === 'GET' || request.method === 'POST')) {
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) return Response.json({ error: 'UNAUTHORIZED' }, { status: 401 });
      const playlistId = playlistTracksMatch[1];
      const playlist = await env.DB.prepare('SELECT id FROM music_playlists WHERE id = ? AND user_id = ?').bind(playlistId, session.user.id).first();
      if (!playlist) return Response.json({ error: 'NOT_FOUND' }, { status: 404 });
      if (request.method === 'GET') {
        const result = await env.DB.prepare('SELECT t.id, t.title, t.artist, t.audio_url, t.created_at FROM music_playlist_tracks pt INNER JOIN music_tracks t ON t.id = pt.track_id WHERE pt.playlist_id = ? ORDER BY pt.position, pt.added_at').bind(playlistId).all();
        return Response.json({ tracks: result.results }, { headers: { 'cache-control': 'no-store' } });
      }
      let payload: { track_id?: unknown };
      try { payload = await request.json() as typeof payload; } catch { return Response.json({ error: 'INVALID_JSON' }, { status: 400 }); }
      const trackId = typeof payload.track_id === 'string' ? payload.track_id : '';
      const ownedTrack = await env.DB.prepare('SELECT id FROM music_tracks WHERE id = ? AND user_id = ?').bind(trackId, session.user.id).first();
      if (!ownedTrack) return Response.json({ error: 'NOT_FOUND' }, { status: 404 });
      await env.DB.prepare('INSERT OR IGNORE INTO music_playlist_tracks (playlist_id, track_id, position) VALUES (?, ?, (SELECT COALESCE(MAX(position), -1) + 1 FROM music_playlist_tracks WHERE playlist_id = ?))').bind(playlistId, trackId, playlistId).run();
      return Response.json({ added: true }, { status: 201 });
    }

    const createMusicRoomPath = url.pathname === '/api/music/rooms';
    if (createMusicRoomPath && request.method === 'POST') {
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) return Response.json({ error: 'UNAUTHORIZED' }, { status: 401 });
      let payload: { track_id?: unknown };
      try { payload = await request.json() as typeof payload; } catch { return Response.json({ error: 'INVALID_JSON' }, { status: 400 }); }
      const trackId = typeof payload.track_id === 'string' ? payload.track_id : '';
      const track = await env.DB.prepare('SELECT id FROM music_tracks WHERE id = ? AND user_id = ?').bind(trackId, session.user.id).first();
      if (!track) return Response.json({ error: 'TRACK_NOT_FOUND' }, { status: 404 });
      const id = crypto.randomUUID();
      const code = crypto.randomUUID().replaceAll('-', '').slice(0, 12).toUpperCase();
      await env.DB.batch([
        env.DB.prepare('INSERT INTO music_rooms (id, code, owner_user_id, current_track_id) VALUES (?, ?, ?, ?)').bind(id, code, session.user.id, trackId),
        env.DB.prepare('INSERT INTO music_room_members (room_id, user_id) VALUES (?, ?)').bind(id, session.user.id),
      ]);
      return Response.json({ room: { id, code, owner_user_id: session.user.id } }, { status: 201, headers: { 'cache-control': 'no-store' } });
    }

    const musicRoomStateMatch = url.pathname.match(new RegExp('^/api/music/rooms/([A-Za-z0-9]+)/state$'));
    if (musicRoomStateMatch && request.method === 'PATCH') {
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) return Response.json({ error: 'UNAUTHORIZED' }, { status: 401 });
      const code = musicRoomStateMatch[1].toUpperCase();
      const room = await env.DB.prepare('SELECT id, owner_user_id, current_track_id FROM music_rooms WHERE code = ?').bind(code).first<{ id: string; owner_user_id: string; current_track_id: string }>();
      if (!room) return Response.json({ error: 'ROOM_NOT_FOUND' }, { status: 404 });
      if (room.owner_user_id !== session.user.id) return Response.json({ error: 'HOST_ONLY' }, { status: 403 });
      let payload: { is_playing?: unknown; position_seconds?: unknown };
      try { payload = await request.json() as typeof payload; } catch { return Response.json({ error: 'INVALID_JSON' }, { status: 400 }); }
      const position = Number(payload.position_seconds);
      if (typeof payload.is_playing !== 'boolean' || !Number.isFinite(position) || position < 0 || position > 86400) return Response.json({ error: 'INVALID_PLAYBACK_STATE' }, { status: 400 });
      await env.DB.prepare("UPDATE music_rooms SET is_playing = ?, playback_position_seconds = ?, updated_at = datetime('now') WHERE id = ?")
        .bind(payload.is_playing ? 1 : 0, position, room.id).run();
      return Response.json({ updated: true });
    }

    const musicRoomJoinMatch = url.pathname.match(new RegExp('^/api/music/rooms/([A-Za-z0-9]+)/join$'));
    if (musicRoomJoinMatch && request.method === 'POST') {
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) return Response.json({ error: 'UNAUTHORIZED' }, { status: 401 });
      const code = musicRoomJoinMatch[1].toUpperCase();
      const room = await env.DB.prepare('SELECT id FROM music_rooms WHERE code = ?').bind(code).first<{ id: string }>();
      if (!room) return Response.json({ error: 'ROOM_NOT_FOUND' }, { status: 404 });
      await env.DB.prepare('INSERT OR IGNORE INTO music_room_members (room_id, user_id) VALUES (?, ?)').bind(room.id, session.user.id).run();
      return Response.json({ joined: true });
    }

    const musicRoomMatch = url.pathname.match(new RegExp('^/api/music/rooms/([A-Za-z0-9]+)$'));
    if (musicRoomMatch && request.method === 'GET') {
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) return Response.json({ error: 'UNAUTHORIZED' }, { status: 401 });
      const code = musicRoomMatch[1].toUpperCase();
      const room = await env.DB.prepare('SELECT id, code, owner_user_id, current_track_id, playback_position_seconds, is_playing, updated_at FROM music_rooms WHERE code = ?').bind(code).first<{ id: string; code: string; owner_user_id: string; current_track_id: string; playback_position_seconds: number; is_playing: number; updated_at: string }>();
      if (!room) return Response.json({ error: 'ROOM_NOT_FOUND' }, { status: 404 });
      const member = await env.DB.prepare('SELECT 1 AS ok FROM music_room_members WHERE room_id = ? AND user_id = ?').bind(room.id, session.user.id).first();
      if (!member) return Response.json({ error: 'ROOM_ACCESS_REQUIRED' }, { status: 403 });
      const [track, participants] = await Promise.all([
        env.DB.prepare('SELECT id, title, artist, audio_url, created_at FROM music_tracks WHERE id = ?').bind(room.current_track_id).first(),
        env.DB.prepare('SELECT u.id AS user_id, u.name, u.image FROM music_room_members rm INNER JOIN user u ON u.id = rm.user_id WHERE rm.room_id = ? ORDER BY rm.joined_at').bind(room.id).all(),
      ]);
      return Response.json({ room: { ...room, is_playing: Boolean(room.is_playing) }, track, participants: participants.results }, { headers: { 'cache-control': 'no-store' } });
    }

    const createWatchPartyPath = url.pathname === '/api/watch/parties';
    if (createWatchPartyPath && request.method === 'POST') {
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) return Response.json({ error: 'UNAUTHORIZED' }, { status: 401 });
      let payload: { title?: unknown; video_url?: unknown };
      try { payload = await request.json() as typeof payload; } catch { return Response.json({ error: 'INVALID_JSON' }, { status: 400 }); }
      const title = typeof payload.title === 'string' ? payload.title.trim() : '';
      let videoUrl: URL;
      try { videoUrl = new URL(typeof payload.video_url === 'string' ? payload.video_url : ''); } catch { return Response.json({ error: 'INVALID_VIDEO_URL' }, { status: 400 }); }
      const extension = videoUrl.pathname.toLowerCase().match(/\.(mp4|webm|ogv)$/)?.[1];
      if (!title || title.length > 80 || videoUrl.protocol !== 'https:' || videoUrl.username || videoUrl.password || !extension) return Response.json({ error: 'INVALID_VIDEO_URL', message: 'Provide a title and a direct HTTPS MP4, WebM, or Ogg video URL.' }, { status: 400 });
      const id = crypto.randomUUID();
      const code = crypto.randomUUID().replaceAll('-', '').slice(0, 10).toUpperCase();
      await env.DB.batch([
        env.DB.prepare('INSERT INTO watch_parties (id, code, owner_user_id, title, video_url) VALUES (?, ?, ?, ?, ?)').bind(id, code, session.user.id, title, videoUrl.toString()),
        env.DB.prepare('INSERT INTO watch_party_members (party_id, user_id) VALUES (?, ?)').bind(id, session.user.id),
      ]);
      return Response.json({ room: { id, code, owner_user_id: session.user.id, title, video_url: videoUrl.toString() } }, { status: 201, headers: { 'cache-control': 'no-store' } });
    }

    const watchPartyJoinMatch = url.pathname.match(/^\/api\/watch\/parties\/([A-Za-z0-9]+)\/join$/);
    if (watchPartyJoinMatch && request.method === 'POST') {
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) return Response.json({ error: 'UNAUTHORIZED' }, { status: 401 });
      const party = await env.DB.prepare('SELECT id FROM watch_parties WHERE code = ?').bind(watchPartyJoinMatch[1].toUpperCase()).first<{ id: string }>();
      if (!party) return Response.json({ error: 'ROOM_NOT_FOUND' }, { status: 404 });
      await env.DB.prepare('INSERT OR IGNORE INTO watch_party_members (party_id, user_id) VALUES (?, ?)').bind(party.id, session.user.id).run();
      return Response.json({ joined: true });
    }

    const watchPartyStateMatch = url.pathname.match(/^\/api\/watch\/parties\/([A-Za-z0-9]+)\/state$/);
    if (watchPartyStateMatch && request.method === 'PATCH') {
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) return Response.json({ error: 'UNAUTHORIZED' }, { status: 401 });
      const party = await env.DB.prepare('SELECT id, owner_user_id FROM watch_parties WHERE code = ?').bind(watchPartyStateMatch[1].toUpperCase()).first<{ id: string; owner_user_id: string }>();
      if (!party) return Response.json({ error: 'ROOM_NOT_FOUND' }, { status: 404 });
      if (party.owner_user_id !== session.user.id) return Response.json({ error: 'HOST_ONLY' }, { status: 403 });
      let payload: { is_playing?: unknown; position_seconds?: unknown };
      try { payload = await request.json() as typeof payload; } catch { return Response.json({ error: 'INVALID_JSON' }, { status: 400 }); }
      const position = Number(payload.position_seconds);
      if (typeof payload.is_playing !== 'boolean' || !Number.isFinite(position) || position < 0 || position > 86400) return Response.json({ error: 'INVALID_PLAYBACK_STATE' }, { status: 400 });
      await env.DB.prepare("UPDATE watch_parties SET is_playing = ?, playback_position_seconds = ?, updated_at = datetime('now') WHERE id = ?").bind(payload.is_playing ? 1 : 0, position, party.id).run();
      return Response.json({ updated: true });
    }

    const watchPartyLeaveMatch = url.pathname.match(/^\/api\/watch\/parties\/([A-Za-z0-9]+)\/leave$/);
    if (watchPartyLeaveMatch && request.method === 'POST') {
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) return Response.json({ error: 'UNAUTHORIZED' }, { status: 401 });
      const party = await env.DB.prepare('SELECT id, owner_user_id FROM watch_parties WHERE code = ?').bind(watchPartyLeaveMatch[1].toUpperCase()).first<{ id: string; owner_user_id: string }>();
      if (!party) return Response.json({ error: 'ROOM_NOT_FOUND' }, { status: 404 });
      if (party.owner_user_id === session.user.id) {
        await env.DB.prepare('DELETE FROM watch_parties WHERE id = ?').bind(party.id).run();
      } else {
        await env.DB.prepare('DELETE FROM watch_party_members WHERE party_id = ? AND user_id = ?').bind(party.id, session.user.id).run();
        const remaining = await env.DB.prepare('SELECT COUNT(*) AS count FROM watch_party_members WHERE party_id = ?').bind(party.id).first<{ count: number }>();
        if ((remaining?.count ?? 0) === 0) await env.DB.prepare('DELETE FROM watch_parties WHERE id = ?').bind(party.id).run();
      }
      return Response.json({ left: true });
    }

    const watchPartyMatch = url.pathname.match(/^\/api\/watch\/parties\/([A-Za-z0-9]+)$/);
    if (watchPartyMatch && request.method === 'GET') {
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) return Response.json({ error: 'UNAUTHORIZED' }, { status: 401 });
      const party = await env.DB.prepare('SELECT id, code, owner_user_id, title, video_url, playback_position_seconds, is_playing, updated_at FROM watch_parties WHERE code = ?').bind(watchPartyMatch[1].toUpperCase()).first<{ id: string; code: string; owner_user_id: string; title: string; video_url: string; playback_position_seconds: number; is_playing: number; updated_at: string }>();
      if (!party) return Response.json({ error: 'ROOM_NOT_FOUND' }, { status: 404 });
      const member = await env.DB.prepare('SELECT 1 AS ok FROM watch_party_members WHERE party_id = ? AND user_id = ?').bind(party.id, session.user.id).first();
      if (!member) return Response.json({ error: 'ROOM_ACCESS_REQUIRED' }, { status: 403 });
      const participants = await env.DB.prepare('SELECT u.id AS user_id, u.name, u.image FROM watch_party_members wm INNER JOIN user u ON u.id = wm.user_id WHERE wm.party_id = ? ORDER BY wm.joined_at').bind(party.id).all();
      return Response.json({ room: { ...party, is_playing: Boolean(party.is_playing), participants: participants.results } }, { headers: { 'cache-control': 'no-store' } });
    }

    const inviteJoinMatch = url.pathname.match(/^\/api\/invites\/([A-Za-z0-9-]+)\/join$/);
    const invitePreviewMatch = url.pathname.match(/^\/api\/invites\/([A-Za-z0-9-]+)$/);
    if (invitePreviewMatch && request.method === 'GET') {
      const invite = await env.DB.prepare(
        `SELECT ci.token, ci.expires_at, c.id AS community_id, c.name AS community_name, c.description
         FROM community_invites ci INNER JOIN communities c ON c.id = ci.community_id
         WHERE ci.token = ? AND ci.expires_at > datetime('now')`,
      ).bind(invitePreviewMatch[1]).first();
      if (!invite) return Response.json({ error: 'INVITE_INVALID' }, { status: 404 });
      return Response.json({ invite }, { headers: { 'cache-control': 'no-store' } });
    }
    if (inviteJoinMatch && request.method === 'POST') {
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) return Response.json({ error: 'UNAUTHORIZED' }, { status: 401 });
      const invite = await env.DB.prepare(
        `SELECT ci.community_id, c.name AS community_name, c.slug
         FROM community_invites ci INNER JOIN communities c ON c.id = ci.community_id
         WHERE ci.token = ? AND ci.expires_at > datetime('now')`,
      ).bind(inviteJoinMatch[1]).first<{ community_id: string; community_name: string; slug: string }>();
      if (!invite) return Response.json({ error: 'INVITE_INVALID' }, { status: 404 });
      await env.DB.prepare(
        "INSERT OR IGNORE INTO community_members (community_id, user_id, role) VALUES (?, ?, 'member')",
      ).bind(invite.community_id, session.user.id).run();
      return Response.json({ community: { id: invite.community_id, name: invite.community_name, slug: invite.slug, role: 'member' } }, { status: 200, headers: { 'cache-control': 'no-store' } });
    }

    const communityInviteMatch = url.pathname.match(/^\/api\/communities\/([^/]+)\/invites$/);
    if (communityInviteMatch && request.method === 'POST') {
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) return Response.json({ error: 'UNAUTHORIZED' }, { status: 401 });
      const communityId = communityInviteMatch[1];
      const member = await env.DB.prepare(
        'SELECT role FROM community_members WHERE community_id = ? AND user_id = ?',
      ).bind(communityId, session.user.id).first<{ role: string }>();
      if (!member) return Response.json({ error: 'NOT_FOUND' }, { status: 404 });
      if (!['owner', 'admin', 'moderator'].includes(member.role)) {
        return Response.json({ error: 'FORBIDDEN' }, { status: 403 });
      }
      const token = crypto.randomUUID();
      const id = crypto.randomUUID();
      await env.DB.prepare(
        "INSERT INTO community_invites (id, token, community_id, created_by, expires_at) VALUES (?, ?, ?, ?, datetime('now', '+7 days'))",
      ).bind(id, token, communityId, session.user.id).run();
      return Response.json({ invite: { token, url: '/invite/' + token, expires_in_days: 7 } }, { status: 201, headers: { 'cache-control': 'no-store' } });
    }

    const communityMembersMatch = url.pathname.match(/^\/api\/communities\/([^/]+)\/members$/);
    if (communityMembersMatch && request.method === 'GET') {
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) return Response.json({ error: 'UNAUTHORIZED' }, { status: 401 });
      const communityId = communityMembersMatch[1];
      const access = await env.DB.prepare('SELECT role FROM community_members WHERE community_id = ? AND user_id = ?').bind(communityId, session.user.id).first<{ role: string }>();
      if (!access) return Response.json({ error: 'NOT_FOUND' }, { status: 404 });
      const result = await env.DB.prepare(
        `SELECT cm.user_id, cm.role, cm.joined_at, u.name, u.image
         FROM community_members cm INNER JOIN user u ON u.id = cm.user_id
         WHERE cm.community_id = ? ORDER BY CASE cm.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 WHEN 'moderator' THEN 2 ELSE 3 END, cm.joined_at`,
      ).bind(communityId).all();
      return Response.json({ members: result.results }, { headers: { 'cache-control': 'no-store' } });
    }
    const memberActionMatch = url.pathname.match(/^\/api\/communities\/([^/]+)\/members\/([^/]+)$/);
    if (memberActionMatch && (request.method === 'PATCH' || request.method === 'DELETE')) {
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) return Response.json({ error: 'UNAUTHORIZED' }, { status: 401 });
      const [, communityId, targetUserId] = memberActionMatch;
      const actor = await env.DB.prepare('SELECT role FROM community_members WHERE community_id = ? AND user_id = ?').bind(communityId, session.user.id).first<{ role: string }>();
      const target = await env.DB.prepare('SELECT role FROM community_members WHERE community_id = ? AND user_id = ?').bind(communityId, targetUserId).first<{ role: string }>();
      if (!actor || !target) return Response.json({ error: 'NOT_FOUND' }, { status: 404 });
      if (request.method === 'PATCH') {
        if (actor.role !== 'owner') return Response.json({ error: 'FORBIDDEN', message: 'Only the community owner can change roles.' }, { status: 403 });
        if (target.role === 'owner' || targetUserId === session.user.id) return Response.json({ error: 'OWNER_PROTECTED' }, { status: 400 });
        let payload: { role?: unknown };
        try { payload = await request.json() as { role?: unknown }; } catch { return Response.json({ error: 'INVALID_JSON' }, { status: 400 }); }
        if (!['admin', 'moderator', 'member'].includes(String(payload.role))) return Response.json({ error: 'INVALID_ROLE' }, { status: 400 });
        await env.DB.prepare('UPDATE community_members SET role = ? WHERE community_id = ? AND user_id = ?').bind(payload.role, communityId, targetUserId).run();
        return Response.json({ member: { user_id: targetUserId, role: payload.role } });
      }
      if (target.role === 'owner' || targetUserId === session.user.id) return Response.json({ error: 'OWNER_PROTECTED', message: 'The owner cannot be removed through member management.' }, { status: 400 });
      if (actor.role !== 'owner' && !(actor.role === 'admin' && target.role === 'member')) return Response.json({ error: 'FORBIDDEN' }, { status: 403 });
      await env.DB.prepare('DELETE FROM community_members WHERE community_id = ? AND user_id = ?').bind(communityId, targetUserId).run();
      return Response.json({ removed: true });
    }

    const communityInvitesMatch = url.pathname.match(/^\/api\/communities\/([^/]+)\/invites$/);
    if (communityInvitesMatch && request.method === 'GET') {
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) return Response.json({ error: 'UNAUTHORIZED' }, { status: 401 });
      const communityId = communityInvitesMatch[1];
      const actor = await env.DB.prepare('SELECT role FROM community_members WHERE community_id = ? AND user_id = ?').bind(communityId, session.user.id).first<{ role: string }>();
      if (!actor) return Response.json({ error: 'NOT_FOUND' }, { status: 404 });
      if (!['owner', 'admin', 'moderator'].includes(actor.role)) return Response.json({ error: 'FORBIDDEN' }, { status: 403 });
      const result = await env.DB.prepare("SELECT id, token, created_by, expires_at, created_at FROM community_invites WHERE community_id = ? AND expires_at > datetime('now') ORDER BY created_at DESC").bind(communityId).all();
      return Response.json({ invites: result.results }, { headers: { 'cache-control': 'no-store' } });
    }
    const inviteRevokeMatch = url.pathname.match(/^\/api\/communities\/([^/]+)\/invites\/([^/]+)$/);
    if (inviteRevokeMatch && request.method === 'DELETE') {
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) return Response.json({ error: 'UNAUTHORIZED' }, { status: 401 });
      const [, communityId, inviteId] = inviteRevokeMatch;
      const actor = await env.DB.prepare('SELECT role FROM community_members WHERE community_id = ? AND user_id = ?').bind(communityId, session.user.id).first<{ role: string }>();
      if (!actor) return Response.json({ error: 'NOT_FOUND' }, { status: 404 });
      if (!['owner', 'admin'].includes(actor.role)) return Response.json({ error: 'FORBIDDEN' }, { status: 403 });
      const result = await env.DB.prepare('DELETE FROM community_invites WHERE id = ? AND community_id = ?').bind(inviteId, communityId).run();
      if (!result.meta.changes) return Response.json({ error: 'NOT_FOUND' }, { status: 404 });
      return Response.json({ revoked: true });
    }

    const createVoiceRoomPath = url.pathname === '/api/voice/rooms';
    if (createVoiceRoomPath && request.method === 'POST') {
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) return Response.json({ error: 'UNAUTHORIZED' }, { status: 401 });
      let createPayload: { room_type?: unknown } = {};
      try { createPayload = await request.json() as typeof createPayload; } catch { /* empty body defaults to voice */ }
      const roomType = createPayload.room_type === 'video' ? 'video' : createPayload.room_type === undefined || createPayload.room_type === 'voice' ? 'voice' : null;
      if (!roomType) return Response.json({ error: 'INVALID_ROOM_TYPE' }, { status: 400 });
      const id = crypto.randomUUID();
      const code = crypto.randomUUID().replaceAll('-', '').slice(0, 8).toUpperCase();
      await env.DB.batch([
        env.DB.prepare('INSERT INTO voice_rooms (id, code, owner_user_id, room_type) VALUES (?, ?, ?, ?)').bind(id, code, session.user.id, roomType),
        env.DB.prepare('INSERT INTO voice_room_members (room_id, user_id) VALUES (?, ?)').bind(id, session.user.id),
      ]);
      return Response.json({ room: { id, code, owner_user_id: session.user.id, room_type: roomType } }, { status: 201, headers: { 'cache-control': 'no-store' } });
    }

    const voiceRoomJoinMatch = url.pathname.match(/^\/api\/voice\/rooms\/([A-Za-z0-9]+)\/join$/);
    if (voiceRoomJoinMatch && request.method === 'POST') {
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) return Response.json({ error: 'UNAUTHORIZED' }, { status: 401 });
      let joinPayload: { room_type?: unknown } = {};
      try { joinPayload = await request.json() as typeof joinPayload; } catch { /* legacy voice join */ }
      const requestedType = joinPayload.room_type === 'video' ? 'video' : 'voice';
      const room = await env.DB.prepare('SELECT id, room_type FROM voice_rooms WHERE code = ?').bind(voiceRoomJoinMatch[1].toUpperCase()).first<{ id: string; room_type: string }>();
      if (!room) return Response.json({ error: 'ROOM_NOT_FOUND' }, { status: 404 });
      if (room.room_type !== requestedType) return Response.json({ error: 'ROOM_TYPE_MISMATCH' }, { status: 409 });
      const count = await env.DB.prepare('SELECT COUNT(*) AS count FROM voice_room_members WHERE room_id = ?').bind(room.id).first<{ count: number }>();
      const already = await env.DB.prepare('SELECT 1 AS ok FROM voice_room_members WHERE room_id = ? AND user_id = ?').bind(room.id, session.user.id).first();
      if (!already && (count?.count ?? 0) >= 6) return Response.json({ error: 'ROOM_FULL' }, { status: 409 });
      await env.DB.prepare('INSERT OR IGNORE INTO voice_room_members (room_id, user_id) VALUES (?, ?)').bind(room.id, session.user.id).run();
      return Response.json({ joined: true });
    }

    const voiceRoomLeaveMatch = url.pathname.match(/^\/api\/voice\/rooms\/([A-Za-z0-9]+)\/leave$/);
    if (voiceRoomLeaveMatch && request.method === 'POST') {
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) return Response.json({ error: 'UNAUTHORIZED' }, { status: 401 });
      const room = await env.DB.prepare('SELECT id, owner_user_id FROM voice_rooms WHERE code = ?').bind(voiceRoomLeaveMatch[1].toUpperCase()).first<{ id: string; owner_user_id: string }>();
      if (!room) return Response.json({ error: 'ROOM_NOT_FOUND' }, { status: 404 });
      await env.DB.batch([
        env.DB.prepare('DELETE FROM voice_room_members WHERE room_id = ? AND user_id = ?').bind(room.id, session.user.id),
        env.DB.prepare('DELETE FROM voice_signals WHERE room_id = ? AND (sender_user_id = ? OR recipient_user_id = ?)').bind(room.id, session.user.id, session.user.id),
      ]);
      const remaining = await env.DB.prepare('SELECT COUNT(*) AS count FROM voice_room_members WHERE room_id = ?').bind(room.id).first<{ count: number }>();
      if ((remaining?.count ?? 0) === 0) await env.DB.prepare('DELETE FROM voice_rooms WHERE id = ?').bind(room.id).run();
      return Response.json({ left: true });
    }

    const voiceRoomSignalsMatch = url.pathname.match(/^\/api\/voice\/rooms\/([A-Za-z0-9]+)\/signals$/);
    if (voiceRoomSignalsMatch && (request.method === 'GET' || request.method === 'POST')) {
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) return Response.json({ error: 'UNAUTHORIZED' }, { status: 401 });
      const room = await env.DB.prepare('SELECT id FROM voice_rooms WHERE code = ?').bind(voiceRoomSignalsMatch[1].toUpperCase()).first<{ id: string }>();
      if (!room) return Response.json({ error: 'ROOM_NOT_FOUND' }, { status: 404 });
      const member = await env.DB.prepare('SELECT 1 AS ok FROM voice_room_members WHERE room_id = ? AND user_id = ?').bind(room.id, session.user.id).first();
      if (!member) return Response.json({ error: 'ROOM_ACCESS_REQUIRED' }, { status: 403 });
      if (request.method === 'GET') {
        const after = Math.max(0, Number(url.searchParams.get('after') || 0));
        const result = await env.DB.prepare(
          'SELECT id, sender_user_id, signal_type, payload FROM voice_signals WHERE room_id = ? AND recipient_user_id = ? AND id > ? ORDER BY id LIMIT 100',
        ).bind(room.id, session.user.id, Number.isFinite(after) ? after : 0).all();
        const signals = result.results.map((row) => ({ ...row, payload: JSON.parse(String(row.payload)) }));
        const cursor = signals.length ? Number(signals[signals.length - 1].id) : after;
        return Response.json({ signals, cursor }, { headers: { 'cache-control': 'no-store' } });
      }
      let payload: { to_user_id?: unknown; type?: unknown; payload?: unknown };
      try { payload = await request.json() as typeof payload; } catch { return Response.json({ error: 'INVALID_JSON' }, { status: 400 }); }
      const toUserId = typeof payload.to_user_id === 'string' ? payload.to_user_id : '';
      const type = payload.type;
      const signalPayload = payload.payload;
      const encoded = JSON.stringify(signalPayload);
      if (!toUserId || toUserId === session.user.id || !['offer', 'answer', 'ice'].includes(String(type)) || !encoded || encoded.length > 16000) {
        return Response.json({ error: 'INVALID_SIGNAL' }, { status: 400 });
      }
      const recipient = await env.DB.prepare('SELECT 1 AS ok FROM voice_room_members WHERE room_id = ? AND user_id = ?').bind(room.id, toUserId).first();
      if (!recipient) return Response.json({ error: 'RECIPIENT_NOT_IN_ROOM' }, { status: 404 });
      const inserted = await env.DB.prepare(
        'INSERT INTO voice_signals (room_id, sender_user_id, recipient_user_id, signal_type, payload) VALUES (?, ?, ?, ?, ?)',
      ).bind(room.id, session.user.id, toUserId, type, encoded).run();
      return Response.json({ sent: true, id: inserted.meta.last_row_id }, { status: 201 });
    }

    const voiceRoomMatch = url.pathname.match(/^\/api\/voice\/rooms\/([A-Za-z0-9]+)$/);
    if (voiceRoomMatch && request.method === 'GET') {
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) return Response.json({ error: 'UNAUTHORIZED' }, { status: 401 });
      const code = voiceRoomMatch[1].toUpperCase();
      const room = await env.DB.prepare('SELECT id, code, owner_user_id, room_type, created_at FROM voice_rooms WHERE code = ?').bind(code).first<{ id: string; code: string; owner_user_id: string; room_type: string; created_at: string }>();
      if (!room) return Response.json({ error: 'ROOM_NOT_FOUND' }, { status: 404 });
      const member = await env.DB.prepare('SELECT 1 AS ok FROM voice_room_members WHERE room_id = ? AND user_id = ?').bind(room.id, session.user.id).first();
      if (!member) return Response.json({ error: 'ROOM_ACCESS_REQUIRED' }, { status: 403 });
      await env.DB.batch([
        env.DB.prepare("UPDATE voice_room_members SET last_seen_at = datetime('now') WHERE room_id = ? AND user_id = ?").bind(room.id, session.user.id),
        env.DB.prepare("DELETE FROM voice_room_members WHERE room_id = ? AND last_seen_at < datetime('now', '-45 seconds')").bind(room.id),
        env.DB.prepare("DELETE FROM voice_signals WHERE room_id = ? AND created_at < datetime('now', '-1 day')").bind(room.id),
      ]);
      const result = await env.DB.prepare(
        'SELECT m.user_id, u.name, u.image, m.joined_at FROM voice_room_members m INNER JOIN user u ON u.id = m.user_id WHERE m.room_id = ? ORDER BY m.joined_at',
      ).bind(room.id).all();
      return Response.json({ room, participants: result.results }, { headers: { 'cache-control': 'no-store' } });
    }

    const communityChannelsMatch = url.pathname.match(/^\/api\/communities\/([^/]+)\/channels$/);
    if (communityChannelsMatch && request.method === 'GET') {
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) return Response.json({ error: 'UNAUTHORIZED' }, { status: 401 });
      const communityId = communityChannelsMatch[1];
      const member = await env.DB.prepare('SELECT 1 AS ok FROM community_members WHERE community_id = ? AND user_id = ?').bind(communityId, session.user.id).first();
      if (!member) return Response.json({ error: 'NOT_FOUND' }, { status: 404 });
      const result = await env.DB.prepare('SELECT id, community_id, name, description, channel_type, position, created_at FROM channels WHERE community_id = ? ORDER BY position, created_at').bind(communityId).all();
      return Response.json({ channels: result.results }, { headers: { 'cache-control': 'no-store' } });
    }

    const channelMessagesMatch = url.pathname.match(/^\/api\/channels\/([^/]+)\/messages$/);
    if (channelMessagesMatch && (request.method === 'GET' || request.method === 'POST')) {
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) return Response.json({ error: 'UNAUTHORIZED' }, { status: 401 });
      const channelId = channelMessagesMatch[1];
      const channel = await env.DB.prepare('SELECT c.id, c.community_id FROM channels c INNER JOIN community_members cm ON cm.community_id = c.community_id WHERE c.id = ? AND cm.user_id = ?').bind(channelId, session.user.id).first<{ id: string; community_id: string }>();
      if (!channel) return Response.json({ error: 'NOT_FOUND' }, { status: 404 });
      if (request.method === 'GET') {
        const result = await env.DB.prepare('SELECT m.id, m.channel_id, m.author_id, u.name AS author_name, u.image AS author_image, m.body, m.created_at, m.edited_at FROM messages m INNER JOIN user u ON u.id = m.author_id WHERE m.channel_id = ? ORDER BY m.created_at DESC LIMIT 100').bind(channelId).all();
        return Response.json({ messages: result.results.reverse() }, { headers: { 'cache-control': 'no-store' } });
      }
      let payload: { body?: unknown };
      try { payload = await request.json() as { body?: unknown }; }
      catch { return Response.json({ error: 'INVALID_JSON' }, { status: 400 }); }
      const body = typeof payload.body === 'string' ? payload.body.trim() : '';
      if (!body || body.length > 10000) return Response.json({ error: 'INVALID_MESSAGE', message: 'Messages must be between 1 and 10,000 characters.' }, { status: 400 });
      const id = crypto.randomUUID();
      await env.DB.prepare('INSERT INTO messages (id, channel_id, author_id, body) VALUES (?, ?, ?, ?)').bind(id, channelId, session.user.id, body).run();
      return Response.json({ message: { id, channel_id: channelId, author_id: session.user.id, author_name: session.user.name, author_image: session.user.image, body, created_at: new Date().toISOString() } }, { status: 201, headers: { 'cache-control': 'no-store' } });
    }
    if (url.pathname === '/api/communities' && (request.method === 'GET' || request.method === 'POST')) {
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) {
        return Response.json({ error: 'UNAUTHORIZED' }, { status: 401, headers: { 'cache-control': 'no-store' } });
      }

      if (request.method === 'GET') {
        const result = await env.DB.prepare(
          `SELECT c.id, c.name, c.slug, c.description, c.owner_id, cm.role, c.created_at
           FROM communities c
           INNER JOIN community_members cm ON cm.community_id = c.id
           WHERE cm.user_id = ?
           ORDER BY c.created_at DESC`,
        ).bind(session.user.id).all();
        return Response.json({ communities: result.results }, { headers: { 'cache-control': 'no-store' } });
      }

      let payload: { name?: unknown; description?: unknown };
      try {
        payload = await request.json() as { name?: unknown; description?: unknown };
      } catch {
        return Response.json({ error: 'INVALID_JSON' }, { status: 400 });
      }
      const name = typeof payload.name === 'string' ? payload.name.trim() : '';
      const description = typeof payload.description === 'string' ? payload.description.trim() : '';
      if (name.length < 2 || name.length > 60 || description.length > 280) {
        return Response.json({ error: 'INVALID_COMMUNITY_DETAILS', message: 'Name must be 2–60 characters and description 280 characters or fewer.' }, { status: 400 });
      }

      const id = crypto.randomUUID();
      const slugBase = name.toLowerCase().normalize('NFKD').replace(/[\u0300-\u036f]/g, '').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40) || 'community';
      const slug = `${slugBase}-${id.slice(0, 8)}`;
      await env.DB.batch([
        env.DB.prepare('INSERT INTO communities (id, name, slug, description, owner_id) VALUES (?, ?, ?, ?, ?)').bind(id, name, slug, description, session.user.id),
        env.DB.prepare("INSERT INTO community_members (community_id, user_id, role) VALUES (?, ?, 'owner')").bind(id, session.user.id),
        env.DB.prepare("INSERT INTO channels (id, community_id, name, description, channel_type, position) VALUES (?, ?, 'general', 'A place to start the conversation', 'text', 0)").bind(crypto.randomUUID(), id),
      ]);
      return Response.json({
        community: { id, name, slug, description, owner_id: session.user.id, role: 'owner' },
      }, { status: 201, headers: { 'cache-control': 'no-store' } });
    }

    if (url.pathname === '/api/me' && request.method === 'GET') {
      const session = await auth.api.getSession({ headers: request.headers });
      if (!session) {
        return Response.json({ error: 'UNAUTHORIZED' }, { status: 401, headers: { 'cache-control': 'no-store' } });
      }
      await env.DB.prepare(
        'INSERT OR IGNORE INTO profiles (user_id, display_name) VALUES (?, ?)',
      ).bind(session.user.id, session.user.name).run();
      const profile = await env.DB.prepare(
        'SELECT user_id, display_name, avatar_url, bio FROM profiles WHERE user_id = ?',
      ).bind(session.user.id).first();
      return Response.json({ user: session.user, profile }, { headers: { 'cache-control': 'no-store' } });
    }

    return Response.json({ error: 'NOT_FOUND' }, { status: 404 });
    } catch (error) {
      const detail = error instanceof Error ? `${error.name}: ${error.message}` : String(error);
      if (/D1_ERROR/i.test(detail) && /(daily row read limit|free tier)/i.test(detail)) {
        const now = new Date();
        const resetAt = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + 1));
        const retryAfter = Math.max(1, Math.ceil((resetAt.getTime() - now.getTime()) / 1000));
        const origin = request.headers.get('Origin');
        const headers = new Headers({
          'cache-control': 'no-store',
          'retry-after': String(retryAfter),
          'x-diamond-database-reset': resetAt.toISOString(),
          'vary': 'Origin',
        });
        if (origin) {
          headers.set('access-control-allow-origin', origin);
          headers.set('access-control-allow-credentials', 'true');
          headers.set('access-control-allow-methods', 'GET, POST, PATCH, DELETE, OPTIONS');
          headers.set('access-control-allow-headers', 'Content-Type, Authorization');
        }
        return Response.json({
          error: 'DATABASE_DAILY_LIMIT',
          message: 'Diamondbot has reached today’s free database read allowance. Service will recover automatically after 00:00 UTC.',
          retry_at: resetAt.toISOString(),
        }, { status: 503, headers });
      }
      console.error('Unhandled Diamond Bot API error', error);
      return Response.json({ error: 'INTERNAL_ERROR', message: 'The request could not be completed. Please try again.' }, {
        status: 500,
        headers: { 'cache-control': 'no-store' },
      });
    }
  },
} satisfies ExportedHandler<Env>;
