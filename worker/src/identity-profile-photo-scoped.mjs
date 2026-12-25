/* Dedicated owner-profile capability. Ordinary read-only tokens never grant
 * reads/writes here. The optional renewable grant remains explicitly tied to
 * the original live issuer session, with per-family rotation/revoke only. */
import {handleProfilePhoto} from './identity-profile-photo.mjs';
export const PROFILE_SCOPE='profile_photo:write',PROFILE_CLIENT='AgB4VQm1xL3k9C0fN6wR2vP7dY5sH8zU',PROFILE_RENEWAL_SCOPE='offline_access';
const SITE='https://diamondsite.pages.dev',MAX_AGE=7*86400000,MAX_IDLE=72*3600000;
const HEADERS={'cache-control':'private, no-store','x-content-type-options':'nosniff','cross-origin-resource-policy':'same-origin','referrer-policy':'no-referrer'};
const failure=(error,status)=>Response.json({error},{status,headers:HEADERS});
const oauthError=(status=400)=>Response.json({error:'invalid_grant'},{status,headers:HEADERS});
const digest=async value=>btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value))))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const tokenShape=v=>typeof v==='string'&&/^[A-Za-z]{32}$/.test(v);
const stamp=v=>typeof v==='number'?(v>1e11?v:v*1000):Date.parse(v);
function scopes(value,renewalEnabled){
 try{const a=JSON.parse(value);if(!Array.isArray(a)||new Set(a).size!==a.length)return null;const base=['openid','profile',PROFILE_SCOPE];if(!base.every(x=>a.includes(x)))return null;if(a.length===3)return a;if(renewalEnabled&&a.length===4&&a.includes(PROFILE_RENEWAL_SCOPE))return a;}catch{}return null;
}
function validScopes(row,renewal){const a=scopes(row.scopes,renewal),c=scopes(row.consentScopes,renewal);return a&&c&&a.every(v=>c.includes(v));}
function deadline(row){const start=stamp(row.sessionCreated),end=stamp(row.sessionExpires);return Number.isFinite(start)&&Number.isFinite(end)?Math.min(start+MAX_AGE,end):NaN;}
const GUARD='EXISTS(SELECT 1 FROM oauthAccessToken a JOIN oauthClient c ON c.clientId=a.clientId JOIN oauthConsent co ON co.clientId=a.clientId AND co.userId=a.userId WHERE a.id=? AND a.token=? AND a.clientId=? AND a.userId=? AND a.sessionId=? AND a.revoked IS NULL AND datetime(a.expiresAt)>datetime(?) AND c.disabled=0 AND a.scopes=? AND co.scopes=? AND NOT EXISTS(SELECT 1 FROM identity_locked_session l WHERE l.session_id=a.sessionId))';
async function accessProof(request,{enabled,renewalEnabled=false,db,nativeVerified,now=()=>Date.now()}){
 if(!enabled)return {error:failure('PROFILE_SCOPE_UNAVAILABLE',503)};
 if(request.headers.get('origin')!==SITE||request.headers.has('cookie')||new URL(request.url).search||!['GET','POST'].includes(request.method))return {error:failure('FORBIDDEN',403)};
 const m=/^Bearer ([A-Za-z]{32})$/.exec(request.headers.get('authorization')||'');if(!m)return {error:failure('SIGN_IN_REQUIRED',401)};
 const hash=await digest(m[1]),at=new Date(now()).toISOString();
 const row=await db.prepare('SELECT a.id,a.userId,a.sessionId,a.scopes,a.authorizationCodeId,s.expiresAt,s.expiresAt AS sessionExpires,s.createdAt AS sessionCreated,u.emailVerified,u.username,u.name,co.scopes AS consentScopes FROM oauthAccessToken a JOIN oauthClient c ON c.clientId=a.clientId JOIN session s ON s.id=a.sessionId AND s.userId=a.userId JOIN user u ON u.id=a.userId JOIN oauthConsent co ON co.clientId=a.clientId AND co.userId=a.userId WHERE a.token=? AND a.clientId=? AND a.revoked IS NULL AND c.disabled=0 AND datetime(a.expiresAt)>datetime(?) AND datetime(s.expiresAt)>datetime(?) AND NOT EXISTS(SELECT 1 FROM identity_locked_session l WHERE l.session_id=s.id) LIMIT 1').bind(hash,PROFILE_CLIENT,at,at).first();
 if(!row||!validScopes(row,renewalEnabled)||!row.userId||!row.sessionId||!(row.emailVerified===1||row.emailVerified===true||await nativeVerified(row.userId)))return {error:failure('SIGN_IN_REQUIRED',401)};
 const renewable=scopes(row.scopes,renewalEnabled).includes(PROFILE_RENEWAL_SCOPE);
 if(renewable&&(!Number.isFinite(deadline(row))||deadline(row)<=now()))return {error:failure('SIGN_IN_REQUIRED',401)};
 return {row,hash,renewable};
}
export async function handleScopedProfilePhoto(request,{enabled=false,renewalEnabled=false,db,origin,nativeVerified,now=()=>Date.now()}={}){
 try{
  const proof=await accessProof(request,{enabled,renewalEnabled,db,nativeVerified,now});if(proof.error)return proof.error;const {row,hash,renewable}=proof;
  const scopedHeaders=new Headers(request.headers);scopedHeaders.set('origin',origin);scopedHeaders.delete('authorization');
  const inner=new Request(request.url,{method:request.method,headers:scopedHeaders,...(request.method==='POST'?{body:request.body,duplex:'half'}:{})});
  // Absolute cap must also survive a time-advanced race while JPEG is decoded.
  const timedGuard=renewable?GUARD+' AND datetime(?)>datetime(?)':GUARD;
  const response=await handleProfilePhoto(inner,{origin,db,now,getSession:()=>({user:{id:row.userId},session:{id:row.sessionId,userId:row.userId,expiresAt:row.expiresAt}}),scopedGuard:{sql:timedGuard,args:time=>[row.id,hash,PROFILE_CLIENT,row.userId,row.sessionId,time,row.scopes,row.consentScopes,...(renewable?[new Date(deadline(row)).toISOString(),time]:[])]}});
  const h=new Headers(response.headers);h.set('vary','Authorization');if(response.ok)h.set('x-diamond-sub',row.userId);return new Response(response.body,{status:response.status,headers:h});
 }catch{return failure('PROFILE_SCOPE_UNAVAILABLE',503);}
}
export async function handleScopedProfileAccount(request,options){
 if(request.method!=='GET')return failure('FORBIDDEN',403);
 try{const proof=await accessProof(request,options);if(proof.error)return proof.error;const {row,renewable}=proof;
  if(typeof row.username!=='string'||!/^[A-Za-z0-9._-]{3,32}$/.test(row.username))return failure('SIGN_IN_REQUIRED',401);
  const name=typeof row.name==='string'&&!/[\x00-\x1f\x7f]/.test(row.name)?row.name.trim().slice(0,120):'';
  return Response.json({authenticated:true,sub:row.userId,name:name||row.username,diamondId:row.username,renewable,absoluteExpiresAt:deadline(row)},{headers:HEADERS});
 }catch{return failure('PROFILE_SCOPE_UNAVAILABLE',503);}
}
// Only the exact authorization-code family of this token is revoked. Unlike
// the provider's generic offline replay cleanup, this does not revoke other
// devices belonging to the same user and client.
async function revokeFamily(db,row,now){
 if(!row?.authorizationCodeId||!row.userId)return;
 const revoked=new Date(now()).toISOString();
 await db.batch([
 db.prepare('UPDATE oauthRefreshToken SET revoked=? WHERE clientId=? AND userId=? AND authorizationCodeId=? AND revoked IS NULL').bind(revoked,PROFILE_CLIENT,row.userId,row.authorizationCodeId),
 db.prepare('UPDATE oauthAccessToken SET revoked=? WHERE clientId=? AND userId=? AND authorizationCodeId=? AND revoked IS NULL').bind(revoked,PROFILE_CLIENT,row.userId,row.authorizationCodeId)
 ]);
}
async function refreshRow(db,hash){
 return db.prepare('SELECT r.id,r.token,r.clientId,r.sessionId,r.userId,r.authorizationCodeId,r.scopes,r.revoked,r.expiresAt,r.createdAt AS refreshCreated,s.createdAt AS sessionCreated,s.expiresAt AS sessionExpires,u.emailVerified,co.scopes AS consentScopes,c.disabled,CASE WHEN l.session_id IS NULL THEN 0 ELSE 1 END AS locked FROM oauthRefreshToken r JOIN oauthClient c ON c.clientId=r.clientId LEFT JOIN session s ON s.id=r.sessionId AND s.userId=r.userId LEFT JOIN user u ON u.id=r.userId LEFT JOIN oauthConsent co ON co.clientId=r.clientId AND co.userId=r.userId LEFT JOIN identity_locked_session l ON l.session_id=r.sessionId WHERE r.token=? AND r.clientId=? LIMIT 1').bind(hash,PROFILE_CLIENT).first();
}
async function liveRenewal(row,nativeVerified,now){
 return !!row&&row.disabled===0&&!!row.sessionId&&!!row.authorizationCodeId&&!row.locked&&validScopes(row,true)&&scopes(row.scopes,true).includes(PROFILE_RENEWAL_SCOPE)&&Number.isFinite(deadline(row))&&deadline(row)>now()&&stamp(row.expiresAt)>now()&&Number.isFinite(stamp(row.refreshCreated))&&stamp(row.refreshCreated)+MAX_IDLE>now()&&(row.emailVerified===1||row.emailVerified===true||await nativeVerified(row.userId));
}
// Intercept only dedicated client's refresh grant; all other provider grants
// continue unchanged. The provider's offline_access default survives issuer
// logout, so this exact app MUST revalidate its source session before and after
// rotation, without ever issuing an unbound token to the caller.
export async function guardProfileRefresh(request,{enabled=false,db,nativeVerified,handle,now=()=>Date.now()}={}){
 if(request.method!=='POST')return null;
 const rawPath=new URL(request.url).pathname;let normalized;try{normalized=decodeURIComponent(rawPath).replace(/\/+/g,'/').replace(/\/$/,'');}catch{return null;}
 if(normalized!=='/api/auth/oauth2/token')return null;
 let p,raw;try{raw=await request.clone().text();if(raw.length>16384)return failure('INVALID_REQUEST',400);}catch{return failure('INVALID_REQUEST',400);}
 const type=String(request.headers.get('content-type')||'').toLowerCase();
 if(!type.startsWith('application/x-www-form-urlencoded')) {
  // Other clients stay untouched. Explicitly deny alternative encodings for
  // the dedicated refresh grant, rather than relying on provider parser rules.
  let parsed;try{parsed=JSON.parse(raw);}catch{}
  if((parsed?.client_id===PROFILE_CLIENT&&parsed?.grant_type==='refresh_token')||(raw.includes(PROFILE_CLIENT)&&raw.includes('refresh_token')))return oauthError();
  return null;
 }
 p=new URLSearchParams(raw);
 if(!p.getAll('client_id').includes(PROFILE_CLIENT)||!p.getAll('grant_type').includes('refresh_token'))return null;
 if(rawPath!=='/api/auth/oauth2/token'||request.headers.get('origin')!==SITE||request.headers.has('cookie')||!enabled||p.getAll('client_id').length!==1||p.getAll('grant_type').length!==1||p.getAll('refresh_token').length!==1||!tokenShape(p.get('refresh_token'))||p.has('resource')||p.has('client_secret')||p.has('scope')&&p.get('scope')!=='openid profile profile_photo:write offline_access')return oauthError();
 try{
  const hash=await digest(p.get('refresh_token')),row=await refreshRow(db,hash);
  if(!await liveRenewal(row,nativeVerified,now)||row.revoked){await revokeFamily(db,row,now);return oauthError();}
  const response=await handle(request);
  if(!response.ok){
   const after=await refreshRow(db,hash);
   if(after?.revoked)await revokeFamily(db,row,now);
   return oauthError(response.status>=500?503:400);
  }
  const result=await response.clone().json(),next=tokenShape(result.refresh_token)?await refreshRow(db,await digest(result.refresh_token)):null;
  if(!tokenShape(result.access_token)||!next||next.id===row.id||next.revoked||next.userId!==row.userId||next.sessionId!==row.sessionId||next.authorizationCodeId!==row.authorizationCodeId||!await liveRenewal(next,nativeVerified,now)){
   await revokeFamily(db,row,now);return oauthError();
  }
  // Ensure the access token belongs to that exact rotating family and session,
  // not a provider-issued sessionless token racing an issuer logout.
  const access=await db.prepare('SELECT id FROM oauthAccessToken WHERE token=? AND clientId=? AND userId=? AND sessionId=? AND authorizationCodeId=? AND revoked IS NULL').bind(await digest(result.access_token),PROFILE_CLIENT,row.userId,row.sessionId,row.authorizationCodeId).first();
  if(!access){await revokeFamily(db,row,now);return oauthError();}
  const h=new Headers(response.headers);h.set('cache-control','no-store');return new Response(response.body,{status:response.status,headers:h});
 }catch{return oauthError(503);}
}
export async function handleScopedProfileRevoke(request,{enabled=false,db,now=()=>Date.now()}={}){
 if(!enabled)return failure('PROFILE_SCOPE_UNAVAILABLE',503);
 if(request.method!=='POST'||request.headers.get('origin')!==SITE||request.headers.has('cookie')||new URL(request.url).search)return failure('FORBIDDEN',403);
 const m=/^Bearer ([A-Za-z]{32})$/.exec(request.headers.get('authorization')||'');if(!m)return failure('SIGN_IN_REQUIRED',401);
 const kind=request.headers.get('x-diamond-token-kind');if(kind!=='refresh'&&kind!=='access')return failure('INVALID_REQUEST',400);
 try{const table=kind==='refresh'?'oauthRefreshToken':'oauthAccessToken';const row=await db.prepare('SELECT userId,authorizationCodeId FROM '+table+' WHERE token=? AND clientId=? LIMIT 1').bind(await digest(m[1]),PROFILE_CLIENT).first();if(row)await revokeFamily(db,row,now);return Response.json({ok:true},{headers:HEADERS});}catch{return failure('PROFILE_SCOPE_UNAVAILABLE',503);}
}
