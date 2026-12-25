/* Exact OAuth provider's dedicated opaque capability. No cookie forwarding,
 * no profile-only token, no public owner lookup, no bearer accepted from the
 * browser by the Site BFF. The session and token are checked again atomically
 * in the existing canonical owner's JPEG storage path. */
import {handleProfilePhoto} from './identity-profile-photo.mjs';
export const PROFILE_SCOPE='profile_photo:write',PROFILE_CLIENT='AgB4VQm1xL3k9C0fN6wR2vP7dY5sH8zU';
const SITE='https://diamondsite.pages.dev';
const HEADERS={'cache-control':'private, no-store','x-content-type-options':'nosniff','cross-origin-resource-policy':'same-origin','referrer-policy':'no-referrer'};
const failure=(error,status)=>Response.json({error},{status,headers:HEADERS});
const exactScopes=value=>{try{const a=JSON.parse(value);return Array.isArray(a)&&a.length===3&&new Set(a).size===3&&['openid','profile',PROFILE_SCOPE].every(x=>a.includes(x));}catch{return false;}};
const digest=async value=>btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(value))))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const GUARD='EXISTS(SELECT 1 FROM oauthAccessToken a JOIN oauthClient c ON c.clientId=a.clientId JOIN oauthConsent co ON co.clientId=a.clientId AND co.userId=a.userId WHERE a.id=? AND a.token=? AND a.clientId=? AND a.userId=? AND a.sessionId=? AND a.revoked IS NULL AND datetime(a.expiresAt)>datetime(?) AND c.disabled=0 AND a.scopes=? AND co.scopes=? AND NOT EXISTS(SELECT 1 FROM identity_locked_session l WHERE l.session_id=a.sessionId))';
export async function handleScopedProfilePhoto(request,{enabled=false,db,origin,nativeVerified,now=()=>Date.now()}={}){
 if(!enabled)return failure('PROFILE_SCOPE_UNAVAILABLE',503);
 if(request.headers.get('origin')!==SITE||request.headers.has('cookie')||new URL(request.url).search||!['GET','POST'].includes(request.method))return failure('FORBIDDEN',403);
 const m=/^Bearer ([A-Za-z]{32})$/.exec(request.headers.get('authorization')||'');if(!m)return failure('SIGN_IN_REQUIRED',401);
 try{
  const hash=await digest(m[1]),at=new Date(now()).toISOString();
  const row=await db.prepare('SELECT a.id,a.userId,a.sessionId,a.scopes,s.expiresAt,u.emailVerified,co.scopes AS consentScopes FROM oauthAccessToken a JOIN oauthClient c ON c.clientId=a.clientId JOIN session s ON s.id=a.sessionId AND s.userId=a.userId JOIN user u ON u.id=a.userId JOIN oauthConsent co ON co.clientId=a.clientId AND co.userId=a.userId WHERE a.token=? AND a.clientId=? AND a.revoked IS NULL AND c.disabled=0 AND datetime(a.expiresAt)>datetime(?) AND datetime(s.expiresAt)>datetime(?) AND NOT EXISTS(SELECT 1 FROM identity_locked_session l WHERE l.session_id=s.id) LIMIT 1').bind(hash,PROFILE_CLIENT,at,at).first();
  if(!row||!exactScopes(row.scopes)||!exactScopes(row.consentScopes)||!row.userId||!row.sessionId||!(row.emailVerified===1||row.emailVerified===true||await nativeVerified(row.userId)))return failure('SIGN_IN_REQUIRED',401);
  const scopedHeaders=new Headers(request.headers);scopedHeaders.set('origin',origin);scopedHeaders.delete('authorization');
  const inner=new Request(request.url,{method:request.method,headers:scopedHeaders,...(request.method==='POST'?{body:request.body,duplex:'half'}:{})});
  const response=await handleProfilePhoto(inner,{origin,db,now,getSession:()=>({user:{id:row.userId},session:{id:row.sessionId,userId:row.userId,expiresAt:row.expiresAt}}),scopedGuard:{sql:GUARD,args:stamp=>[row.id,hash,PROFILE_CLIENT,row.userId,row.sessionId,stamp,row.scopes,row.consentScopes]}});
  // Subject is the verified provider's public, immutable subject, not a supplied ID.
  const h=new Headers(response.headers);h.set('vary','Authorization');if(response.ok)h.set('x-diamond-sub',row.userId);return new Response(response.body,{status:response.status,headers:h});
 }catch{return failure('PROFILE_SCOPE_UNAVAILABLE',503);}
}
