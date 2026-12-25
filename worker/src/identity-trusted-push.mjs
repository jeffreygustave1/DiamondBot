// Server-only, optional transport for trusted-device prompts. Never put an OTP in a push.
// RFC 8291 (aes128gcm), RFC 8292 (VAPID), RFC 8030 (transport).
const encoder=new TextEncoder();
const bytes=v=>encoder.encode(v);
const GENERIC="DIAMOND sign-in request. Open Cloud to review";
const concat=(...parts)=>{const result=new Uint8Array(parts.reduce((n,x)=>n+x.length,0));let i=0;for(const part of parts){result.set(part,i);i+=part.length;}return result;};
const b64=v=>btoa(String.fromCharCode(...v)).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");
function unb64(v,n){
 if(typeof v!=="string"||v.length>120||!/^[A-Za-z0-9_-]+$/.test(v))throw Error("invalid key");
 const raw=Uint8Array.from(atob(v.replaceAll("-","+").replaceAll("_","/")),c=>c.charCodeAt(0));
 if(raw.length!==n||b64(raw)!==v)throw Error("invalid key");
 return raw;
}
const random=n=>crypto.getRandomValues(new Uint8Array(n));
const hmac=async(key,data)=>new Uint8Array(await crypto.subtle.sign("HMAC",await crypto.subtle.importKey("raw",key,{name:"HMAC",hash:"SHA-256"},false,["sign"]),data));
const equal=(a,b)=>a.length===b.length&&a.every((v,i)=>v===b[i]);
const pubRaw=(x,y)=>concat(Uint8Array.of(4),unb64(x,32),unb64(y,32));
const posID=s=>typeof s==="string"&&s.length>0&&s.length<=200&&!/[\x00-\x1f\x7f]/.test(s);
const dayOf=ms=>new Date(ms).toISOString().slice(0,10);
const iso=ms=>new Date(ms).toISOString();
const safeStatus=(enabled,key="",enrolled=false)=>({enabled,enrolled,vapidPublicKey:enabled?key:""});

// Accept only canonical HTTPS browser PushSubscription URLs, never generic provider APIs.
// Apple explicitly documents *.push.apple.com. Restrictions intentionally fail closed
// for future provider host/path changes; review those additions rather than widening this rule.
export function trustedPushEndpoint(value){
 if(typeof value!=="string"||value.length>2048||/[^\x21-\x7e]|[\\%?#]/.test(value))return null;
 try{
  const u=new URL(value);
  if(u.protocol!=="https:"||u.username||u.password||u.port||u.href!==value)return null;
  const h=u.hostname,p=u.pathname;
  if(h==="fcm.googleapis.com"&&/^\/fcm\/send\/[A-Za-z0-9_.:-]+$/.test(p))return u;
  if(/^updates(?:-[0-9]+)?\.push\.services\.mozilla\.com$/.test(h)&&/^\/wpush\/v[123]\/[A-Za-z0-9_-]+$/.test(p))return u;
  if(/^[a-z0-9-]+(?:\.[a-z0-9-]+)*\.push\.apple\.com$/.test(h)&&/^\/(?:[A-Za-z0-9_-]+\/){0,3}[A-Za-z0-9_-]+$/.test(p))return u;
  return null;
 }catch{return null;}
}
async function subscriptionOf(input,now){
 if(!input||typeof input!=="object"||Array.isArray(input))throw Error("invalid subscription");
 const {endpoint,keys,expirationTime=null}=input;
 if(!trustedPushEndpoint(endpoint)||!keys||typeof keys!=="object")throw Error("invalid subscription");
 if(expirationTime!==null&&(!Number.isSafeInteger(expirationTime)||expirationTime<=now))throw Error("invalid expiration");
 const client=unb64(keys.p256dh,65),auth=unb64(keys.auth,16);
 if(client[0]!==4)throw Error("invalid point");
 const publicKey=await crypto.subtle.importKey("raw",client,{name:"ECDH",namedCurve:"P-256"},false,[]);
 return {endpoint,p256dh:keys.p256dh,auth:keys.auth,expires:expirationTime,client,authBytes:auth,publicKey};
}
async function makeVapid(input,subject){
 if(typeof input==="string"){if(input.length>1024)throw Error();input=JSON.parse(input);}
 if(!input||input.kty!=="EC"||input.crv!=="P-256"||typeof subject!=="string"||subject.length>254||
 !(/^(?:mailto:[^\s@]+@[^\s@]+\.[^\s@]+|https:\/\/[A-Za-z0-9.-]+(?:\/[A-Za-z0-9._\/-]*)?)$/.test(subject)))throw Error("invalid config");
 const raw=pubRaw(input.x,input.y),d=unb64(input.d,32);
 // Normalize only the expected key members. Verify pairing so a mismatched config fails closed.
 const key=await crypto.subtle.importKey("jwk",{kty:"EC",crv:"P-256",x:input.x,y:input.y,d:b64(d)},{name:"ECDSA",namedCurve:"P-256"},false,["sign"]);
 const checkKey=await crypto.subtle.importKey("raw",raw,{name:"ECDSA",namedCurve:"P-256"},false,["verify"]);
 const probe=bytes("diamond-vapid-key-validation"),signature=await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},key,probe);
 if(!await crypto.subtle.verify({name:"ECDSA",hash:"SHA-256"},checkKey,signature,probe))throw Error("invalid config");
 return {key,raw,publicKey:b64(raw),subject};
}
async function authorization(vapid,endpoint,now){
 const header=b64(bytes(JSON.stringify({typ:"JWT",alg:"ES256"})));
 const claims=b64(bytes(JSON.stringify({aud:endpoint.origin,exp:Math.floor(now/1000)+300,sub:vapid.subject})));
 const unsigned=header+"."+claims;
 const signature=new Uint8Array(await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},vapid.key,bytes(unsigned)));
 if(signature.length!==64)throw Error("signing unavailable");
 return "vapid t="+unsigned+"."+b64(signature)+", k="+vapid.publicKey;
}
async function encryptedPayload(subscription,vapid){
 const pair=await crypto.subtle.generateKey({name:"ECDH",namedCurve:"P-256"},true,["deriveBits"]);
 const server=new Uint8Array(await crypto.subtle.exportKey("raw",pair.publicKey));
 if(server.length!==65||equal(server,vapid.raw))throw Error("invalid ephemeral key");
 const shared=new Uint8Array(await crypto.subtle.deriveBits({name:"ECDH",public:subscription.publicKey},pair.privateKey,256));
 const one=Uint8Array.of(1),salt=random(16);
 const keyPrk=await hmac(subscription.authBytes,shared);
 const ikm=await hmac(keyPrk,concat(bytes("WebPush: info\0"),subscription.client,server,one));
 const prk=await hmac(salt,ikm);
 const key=(await hmac(prk,concat(bytes("Content-Encoding: aes128gcm\0"),one))).slice(0,16);
 const nonce=(await hmac(prk,concat(bytes("Content-Encoding: nonce\0"),one))).slice(0,12);
 const cek=await crypto.subtle.importKey("raw",key,"AES-GCM",false,["encrypt"]);
 const plaintext=concat(bytes(GENERIC),Uint8Array.of(2));
 const ciphertext=new Uint8Array(await crypto.subtle.encrypt({name:"AES-GCM",iv:nonce},cek,plaintext));
 const rs=new Uint8Array(4);new DataView(rs.buffer).setUint32(0,4096);
 return concat(salt,rs,Uint8Array.of(server.length),server,ciphertext);
}
async function deliver(vapid,raw,fetcher,now){
 try{
  const sub=await subscriptionOf(raw,now),endpoint=trustedPushEndpoint(sub.endpoint);
  const body=await encryptedPayload(sub,vapid);
  const response=await fetcher(endpoint.href,{method:"POST",redirect:"manual",credentials:"omit",signal:AbortSignal.timeout(5000),
   headers:{Authorization:await authorization(vapid,endpoint,now),TTL:"60",Urgency:"normal",Topic:"diamond-signin","Content-Encoding":"aes128gcm","Content-Type":"application/octet-stream"},body});
  // Never parse/log provider bodies or endpoints. No retries: uncertain delivery still consumes reservation.
  // Older Workers compatibility dates support manual, not redirect:"error".
  // Explicitly reject redirect responses; never inspect or forward their Location.
  if(response.status>=300&&response.status<400)return "unavailable";
  if(response.status===404||response.status===410)return "expired";
  return response.status===201?"accepted":"unavailable";
 }catch{return "unavailable";}
}
const ACTIVE="JOIN identity_active_trusted_session t ON t.session_id=p.session_id AND t.user_id=p.user_id JOIN session s ON s.id=t.session_id AND s.userId=t.user_id JOIN identity_signin_policy policy ON policy.user_id=t.user_id JOIN user u ON u.id=t.user_id AND u.emailVerified=1";
const LIVE="datetime(s.expiresAt)>datetime(?) AND (p.expires_ms IS NULL OR p.expires_ms>?)";
const trusted="SELECT t.session_id FROM identity_active_trusted_session t JOIN session s ON s.id=t.session_id AND s.userId=t.user_id JOIN identity_signin_policy policy ON policy.user_id=t.user_id JOIN user u ON u.id=t.user_id AND u.emailVerified=1 WHERE t.user_id=? AND t.session_id=? AND datetime(s.expiresAt)>datetime(?)";
const inactiveResult=()=>({ok:false,enrolled:false});
// This factory is invoked server-side only. Caller must supply authenticated session IDs,
// never IDs from client JSON. notify accepts only verified password-stage userId.
export function createTrustedSigninPush({db,enabled=false,vapidPrivateJwk,vapidSubject,fetcher=fetch,nativeEnabled=false,now=()=>Date.now()}={}){
 const activeSql=nativeEnabled?ACTIVE.replace('u.emailVerified=1',"(u.emailVerified=1 OR EXISTS(SELECT 1 FROM identity_native_account n WHERE n.user_id=u.id))"):ACTIVE;
 const trustedSql=nativeEnabled?trusted.replace('u.emailVerified=1',"(u.emailVerified=1 OR EXISTS(SELECT 1 FROM identity_native_account n WHERE n.user_id=u.id))"):trusted;
 const config=enabled===true&&db?makeVapid(vapidPrivateJwk,vapidSubject).catch(()=>null):Promise.resolve(null);
 async function status({userId,sessionId}={}){
  const v=await config;
  if(!v)return safeStatus(false);
  if(!posID(userId)||!posID(sessionId))return safeStatus(false);
  const time=now();
  try{
   if(!await db.prepare(trustedSql).bind(userId,sessionId,iso(time)).first())return safeStatus(false);
   const row=await db.prepare("SELECT p.session_id FROM identity_trusted_push p "+activeSql+" WHERE p.user_id=? AND p.session_id=? AND p.vapid_public_key=? AND "+LIVE).bind(userId,sessionId,v.publicKey,iso(time),time).first();
   return safeStatus(true,v.publicKey,!!row);
  }catch{return safeStatus(false);}
 }
 async function subscribe({userId,sessionId,subscription}={}){
  const v=await config;const time=now();
  if(!v||!posID(userId)||!posID(sessionId))return inactiveResult();
  try{
   const sub=await subscriptionOf(subscription,time);
   // SQL verifies ownership and eligibility atomically. Unique endpoint prevents cross-account takeover.
   // Maximum 3 subscriptions per owner. Re-registration may replace this session's own endpoint.
   const result=await db.prepare("INSERT INTO identity_trusted_push(session_id,user_id,endpoint,p256dh,auth,vapid_public_key,expires_ms,created_ms,updated_ms) SELECT ?,?,?,?,?,?,?,?,? WHERE EXISTS("+trustedSql+") AND ((SELECT COUNT(*) FROM identity_trusted_push p "+activeSql+" WHERE p.user_id=? AND p.session_id<>? AND "+LIVE+")<3) ON CONFLICT(session_id) DO UPDATE SET endpoint=excluded.endpoint,p256dh=excluded.p256dh,auth=excluded.auth,vapid_public_key=excluded.vapid_public_key,expires_ms=excluded.expires_ms,updated_ms=excluded.updated_ms WHERE identity_trusted_push.user_id=excluded.user_id").bind(sessionId,userId,sub.endpoint,sub.p256dh,sub.auth,v.publicKey,sub.expires,time,time,userId,sessionId,iso(time),userId,sessionId,iso(time),time).run();
   const ok=result.meta?.changes===1;
   return {ok,enrolled:ok};
  }catch{return inactiveResult();}
 }
 async function unsubscribe({userId,sessionId}={}){
  if(!db||!posID(userId)||!posID(sessionId))return inactiveResult();
  try{
   // Existing authenticated session can opt out even when transport configuration is unavailable.
   await db.prepare("DELETE FROM identity_trusted_push WHERE user_id=? AND session_id=? AND EXISTS(SELECT 1 FROM session s WHERE s.id=? AND s.userId=? AND datetime(s.expiresAt)>datetime(?))").bind(userId,sessionId,sessionId,userId,iso(now())).run();
   return {ok:true,enrolled:false};
  }catch{return inactiveResult();}
 }
 async function notify({userId,challengeId}={}){
  const v=await config;
  if(!v||!posID(userId)||challengeId!==undefined&&!posID(challengeId))return {accepted:0,attempted:0};
  const t=now(),day=dayOf(t);
  try{
   // Reserve only for a fresh pending challenge, and never retry the same challenge.
   // At most 5 dispatches per account/day, >=60s spacing, <=100 globally/day, max 3 endpoints.
   const r=await db.prepare("INSERT OR IGNORE INTO identity_push_dispatch(challenge_id,user_id,day,created_ms) SELECT id,user_id,?,? FROM identity_pending_signin WHERE user_id=? AND (? IS NULL OR id=?) AND state='pending' AND attempts<5 AND expires_ms>? AND created_ms>=? AND created_ms<=? AND EXISTS(SELECT 1 FROM identity_trusted_push p "+activeSql+" WHERE p.user_id=? AND p.vapid_public_key=? AND "+LIVE+") AND (SELECT COUNT(*) FROM identity_push_dispatch WHERE day=?)<100 AND (SELECT COUNT(*) FROM identity_push_dispatch WHERE user_id=? AND day=?)<5 AND NOT EXISTS(SELECT 1 FROM identity_push_dispatch WHERE user_id=? AND day>=? AND created_ms>?) ORDER BY created_ms DESC,id DESC LIMIT 1").bind(day,t,userId,challengeId??null,challengeId??null,t,t-60000,t,userId,v.publicKey,iso(t),t,day,userId,day,userId,dayOf(t-60000),t-60000).run();
   if(r.meta?.changes!==1)return {accepted:0,attempted:0};
   const rows=(await db.prepare("SELECT p.* FROM identity_trusted_push p "+activeSql+" WHERE p.user_id=? AND p.vapid_public_key=? AND "+LIVE+" ORDER BY p.updated_ms DESC LIMIT 3").bind(userId,v.publicKey,iso(t),t).all()).results||[];
   let attempted=0,accepted=0;
   for(const row of rows.slice(0,3)){
    // Refresh owner/session binding and endpoint immediately before sending.
    const n=now();
    const current=await db.prepare("SELECT p.* FROM identity_trusted_push p "+activeSql+" WHERE p.user_id=? AND p.session_id=? AND p.endpoint=? AND p.vapid_public_key=? AND "+LIVE).bind(userId,row.session_id,row.endpoint,v.publicKey,iso(n),n).first();
    if(!current||n-t>15000)continue;
    attempted++;
    const result=await deliver(v,{endpoint:current.endpoint,keys:{p256dh:current.p256dh,auth:current.auth},expirationTime:current.expires_ms},fetcher,n);
    if(result==="accepted")accepted++;
    else if(result==="expired")await db.prepare("DELETE FROM identity_trusted_push WHERE user_id=? AND session_id=? AND endpoint=? AND updated_ms=? AND vapid_public_key=?").bind(userId,current.session_id,current.endpoint,current.updated_ms,v.publicKey).run();
   }
   return {accepted,attempted};
  }catch{return {accepted:0,attempted:0};}
 }
 // Bounded daily housekeeping: no active/current day reservation refund. Expired rows are removed.
 async function prune(){
  if(!db)return {ok:false};
  try{
   const t=now();
   await db.prepare("DELETE FROM identity_push_dispatch WHERE challenge_id IN (SELECT challenge_id FROM identity_push_dispatch WHERE day<? LIMIT 1000)").bind(dayOf(t-8*86400000)).run();
   await db.prepare("DELETE FROM identity_trusted_push WHERE session_id IN (SELECT p.session_id FROM identity_trusted_push p LEFT JOIN identity_active_trusted_session d ON d.session_id=p.session_id AND d.user_id=p.user_id LEFT JOIN session s ON s.id=p.session_id AND s.userId=p.user_id WHERE d.session_id IS NULL OR s.id IS NULL OR datetime(s.expiresAt)<=datetime(?) OR p.expires_ms<=? LIMIT 100)").bind(iso(t),t).run();
   return {ok:true};
  }catch{return {ok:false};}
 }
 return {status,subscribe,unsubscribe,notify,prune};
}
