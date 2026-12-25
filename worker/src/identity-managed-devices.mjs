const PREFIX='/api/identity/account/devices';
const headers={'cache-control':'private, no-store','x-content-type-options':'nosniff','referrer-policy':'no-referrer','cross-origin-resource-policy':'same-origin','vary':'Cookie'};
const json=(body,status=200)=>Response.json(body,{status,headers});
const err=(error,status=400)=>json({error},status);
const bytes=v=>new TextEncoder().encode(v),str=v=>new TextDecoder('utf-8',{fatal:true}).decode(v);
const random=n=>crypto.getRandomValues(new Uint8Array(n));
const b64=v=>btoa(String.fromCharCode(...new Uint8Array(v))).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,'');
const unb64=s=>Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0));
const hex=v=>Array.from(new Uint8Array(v),n=>n.toString(16).padStart(2,'0')).join('');
const idOk=v=>typeof v==='string'&&v.length>0&&v.length<=200&&!/[\x00-\x1f\x7f]/.test(v);
const opaque=v=>typeof v==='string'&&v.length>=40&&v.length<=512&&/^[A-Za-z0-9_-]+$/.test(v);
const pwd=v=>typeof v==='string'&&v.length>=1&&v.length<=128;
const iso=t=>new Date(t).toISOString(),day=t=>iso(t).slice(0,10);
const isVerified=u=>u?.emailVerified===true||u?.emailVerified===1;
const configured=secret=>typeof secret==='string'&&/^[a-f0-9]{64}$/.test(secret);
const TRUST='SELECT 1 FROM identity_active_trusted_session tr JOIN session s ON s.id=tr.session_id AND s.userId=tr.user_id WHERE tr.user_id=? AND tr.session_id=? AND tr.created_ms<=? AND datetime(s.expiresAt)>datetime(?)';
const LIVE='SELECT 1 FROM session WHERE userId=? AND id=? AND datetime(expiresAt)>datetime(?)';
async function aes(secret){return crypto.subtle.importKey('raw',await crypto.subtle.digest('SHA-256',bytes('DIAMOND device AEAD v1:'+secret)),{name:'AES-GCM'},false,['encrypt','decrypt']);}
async function seal(secret,scope,uid,value){
 const iv=random(12),cipher=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:bytes(JSON.stringify([scope,uid]))},await aes(secret),bytes(JSON.stringify(value))));
 const out=new Uint8Array(iv.length+cipher.length);out.set(iv);out.set(cipher,iv.length);return b64(out);
}
async function open(secret,scope,uid,value){
 if(!opaque(value))throw Error('invalid handle');const raw=unb64(value);if(b64(raw)!==value)throw Error('invalid handle');
 return JSON.parse(str(await crypto.subtle.decrypt({name:'AES-GCM',iv:raw.slice(0,12),additionalData:bytes(JSON.stringify([scope,uid]))},await aes(secret),raw.slice(12))));
}
async function digest(secret,token){
 const k=await crypto.subtle.importKey('raw',bytes(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);return hex(await crypto.subtle.sign('HMAC',k,bytes(JSON.stringify(['locked-token-v1',token]))));
}
export function deviceLabel(ua){
 const v=typeof ua==='string'?ua.slice(0,512):'';
 const os=/iPad/i.test(v)?'iPad':/iPhone|iPod/i.test(v)?'iPhone':/Android/i.test(v)?(/Mobile/i.test(v)?'Android phone':'Android device'):/Windows/i.test(v)?'Windows computer':/Macintosh|Mac OS/i.test(v)?'Mac':/CrOS/i.test(v)?'Chromebook':/Linux/i.test(v)?'Linux computer':null;
 if(!os)return 'Unidentified device';
 const browser=/Edg(?:A|iOS)?\//i.test(v)?'Edge':/OPR\/|Opera/i.test(v)?'Opera':/Firefox\/|FxiOS\//i.test(v)?'Firefox':/Chrome\/|CriOS\//i.test(v)?'Chrome':/Safari\//i.test(v)?'Safari':null;
 return browser?os+' · '+browser:os;
}
const labelOk=v=>typeof v==='string'&&v.trim().length>0&&v.trim().length<=60&&!/[\x00-\x1f\x7f<>@\u202a-\u202e\u2066-\u2069]/u.test(v);
async function bodyOf(request,rename=false){
 if(!request.body)throw Error();const len=request.headers.get('content-length');if(len&&(!/^\d+$/.test(len)||Number(len)>1024))throw Error();
 const r=request.body.getReader(),data=new Uint8Array(1024);let n=0;try{for(;;){const {value,done}=await r.read();if(done)break;if(n+value.length>1024){await r.cancel();throw Error();}data.set(value,n);n+=value.length;}}finally{r.releaseLock();}
 const obj=JSON.parse(str(data.slice(0,n)));if(!obj||typeof obj!=='object'||Array.isArray(obj))throw Error();
 if(rename){if(!labelOk(obj.label)||Object.keys(obj).some(k=>!['label','deviceId'].includes(k))||('deviceId' in obj&&!opaque(obj.deviceId)))throw Error();}
 else if(Object.keys(obj).length!==2||!opaque(obj.deviceId)||!pwd(obj.currentPassword))throw Error();return obj;
}
// For the auth session-status path, recognize a previously issued locked
// cookie without exposing its token or clearing it. This is informational:
// token replacement blocks every other auth endpoint independently of this.
export async function lockedDeviceCookie(request,db,secret){
 if(!configured(secret))return false;
 const header=request.headers.get('cookie');if(!header||header.length>8192)return false;
 const items=header.split(';').map(c=>c.trim());
 for(const name of ['__Secure-better-auth.session_token','better-auth.session_token']){
  const matches=items.filter(c=>c.startsWith(name+'='));if(matches.length!==1)continue;
  let token;try{token=decodeURIComponent(matches[0].slice(name.length+1)).split('.')[0];}catch{continue;}
  if(!/^[A-Za-z0-9_-]{16,200}$/.test(token))continue;
  if(await db.prepare('SELECT 1 AS ok FROM identity_locked_session l JOIN session s ON s.id=l.session_id AND s.userId=l.user_id WHERE l.token_digest=? AND datetime(s.expiresAt)>datetime(?)').bind(await digest(secret,token),iso(Date.now())).first())return true;
 }
 return false;
}
export async function handleManagedDevices(request,{origin,db,getSession,password,nativeVerified,enabled=false,secret,now=()=>Date.now()}){
 const url=new URL(request.url),action=url.pathname.slice(PREFIX.length);
 if(!configured(secret))return err('DEVICES_UNAVAILABLE',503);
 if(!url.pathname.startsWith(PREFIX)||request.headers.has('sec-fetch-site')&&request.headers.get('sec-fetch-site')!=='same-origin')return err('FORBIDDEN',403);
 if(request.method==='GET'){
  if(action!==''||[...url.searchParams.keys()].some(k=>k!=='cursor')||url.searchParams.getAll('cursor').length>1||request.headers.has('origin')&&request.headers.get('origin')!==origin)return err('INVALID_REQUEST',400);
 }else if(request.method!=='POST'||!['/remove','/lock','/unlock','/rename'].includes(action)||url.search||request.headers.get('origin')!==origin||request.headers.get('content-type')!=='application/json')return err('FORBIDDEN',403);
 try{
  const session=await getSession(),uid=session?.user?.id,sid=session?.session?.id,t=now(),stamp=iso(t);
  if(!idOk(uid)||!idOk(sid)||session.session.userId!==uid||!await db.prepare(LIVE).bind(uid,sid,stamp).first()||await db.prepare('SELECT 1 AS ok FROM identity_locked_session WHERE session_id=?').bind(sid).first())return err('SIGN_IN_REQUIRED',401);
  const user=await db.prepare('SELECT id,emailVerified FROM user WHERE id=?').bind(uid).first();
  if(!user||!isVerified(user)&&!await nativeVerified(uid))return err('VERIFIED_ACCOUNT_REQUIRED',403);
  const trusted=!!await db.prepare(TRUST).bind(uid,sid,t-60000,stamp).first();
  const policy=await db.prepare('SELECT epoch FROM identity_signin_policy WHERE user_id=?').bind(uid).first();
  const managementAvailable=enabled&&trusted&&!!policy;
  if(request.method==='GET'){
   const cursor=url.searchParams.get('cursor');let cursorData=null;
   if(cursor!==null){
    try{cursorData=await open(secret,'device-page-v1',uid,cursor);}catch{return err('INVALID_CURSOR');}
    if(!cursorData||!idOk(cursorData.id)||typeof cursorData.createdAt!=='string'||!Number.isFinite(new Date(cursorData.createdAt).getTime()))return err('INVALID_CURSOR');
   }
   const page=await db.prepare('SELECT s.id,s.createdAt,s.expiresAt,s.userAgent,n.label AS saved_label,CASE WHEN tr.session_id IS NULL THEN 0 ELSE 1 END AS trusted,CASE WHEN l.session_id IS NULL THEN 0 ELSE 1 END AS locked FROM session s LEFT JOIN identity_trusted_session tr ON tr.session_id=s.id AND tr.user_id=s.userId LEFT JOIN identity_locked_session l ON l.session_id=s.id AND l.user_id=s.userId LEFT JOIN identity_device_name n ON n.session_id=s.id AND n.user_id=s.userId WHERE s.userId=? AND datetime(s.expiresAt)>datetime(?)'+(cursorData?' AND (s.createdAt<? OR (s.createdAt=? AND s.id<?))':'')+' ORDER BY s.createdAt DESC,s.id DESC LIMIT 26').bind(uid,stamp,...(cursorData?[cursorData.createdAt,cursorData.createdAt,cursorData.id]:[])).all();
   const records=page.results||[],rows=records.slice(0,25),last=rows.at(-1);
   const devices=await Promise.all(rows.map(async r=>({id:await seal(secret,'device-handle-v1',uid,{sid:r.id}),label:r.saved_label|| (deviceLabel(r.userAgent)==='Unidentified device'&&r.id===sid?deviceLabel(request.headers.get('user-agent')):deviceLabel(r.userAgent)),current:r.id===sid,trusted:!!r.trusted,locked:!!r.locked,createdAt:iso(r.createdAt),expiresAt:iso(r.expiresAt)})));
   return json({devices,nextCursor:records.length>25?await seal(secret,'device-page-v1',uid,{id:last.id,createdAt:last.createdAt}):null,managementAvailable,lockAvailable:managementAvailable,renameAvailable:enabled});
  }
  if(!enabled)return err('DEVICES_UNAVAILABLE',503);
  if(action==='/rename'){
   let body,target=sid;try{body=await bodyOf(request,true);if(body.deviceId)target=(await open(secret,'device-handle-v1',uid,body.deviceId))?.sid;}catch{return err('INVALID_DEVICE',400);}
   if(!idOk(target))return err('INVALID_DEVICE');
   if(target!==sid&&!managementAvailable)return err('TRUSTED_DEVICE_REQUIRED',403);
   const gate=target===sid?'': ' AND EXISTS('+TRUST+')';
   const result=await db.prepare('INSERT INTO identity_device_name(session_id,user_id,label) SELECT id,userId,? FROM session WHERE id=? AND userId=? AND datetime(expiresAt)>datetime(?) AND EXISTS('+LIVE+') AND NOT EXISTS(SELECT 1 FROM identity_locked_session WHERE session_id=?)'+gate+' ON CONFLICT(session_id) DO UPDATE SET label=excluded.label WHERE identity_device_name.user_id=excluded.user_id').bind(body.label.trim(),target,uid,stamp,uid,sid,stamp,sid,...(target===sid?[]:[uid,sid,t-60000,stamp])).run();
   return result.meta?.changes===1?json({ok:true}):err('DEVICE_UNAVAILABLE',409);
  }
  if(!managementAvailable)return err('TRUSTED_DEVICE_REQUIRED',403);
  let body,target;try{body=await bodyOf(request);target=(await open(secret,'device-handle-v1',uid,body.deviceId))?.sid;}catch{return err('INVALID_DEVICE',400);}
  if(!idOk(target))return err('INVALID_DEVICE');
  if(target===sid)return err('KEEP_CURRENT_DEVICE',409);
  if(!password||typeof password.verify!=='function')return err('DEVICES_UNAVAILABLE',503);
  const attempt=crypto.randomUUID(),today=day(t);
  await db.prepare('DELETE FROM identity_managed_device_attempt WHERE rowid IN (SELECT rowid FROM identity_managed_device_attempt WHERE day<? LIMIT 100)').bind(day(t-8*86400000)).run();
  const reserved=await db.prepare('INSERT INTO identity_managed_device_attempt(id,user_id,day,created_ms) SELECT ?,?,?,? WHERE (SELECT COUNT(*) FROM identity_managed_device_attempt WHERE day=?)<1000 AND (SELECT COUNT(*) FROM identity_managed_device_attempt WHERE user_id=? AND day=?)<10 AND NOT EXISTS(SELECT 1 FROM identity_managed_device_attempt WHERE user_id=? AND day=? AND created_ms>?)').bind(attempt,uid,today,t,today,uid,today,uid,today,t-5000).run();
  if(reserved.meta?.changes!==1)return err('TRY_LATER',429);
  const account=await db.prepare("SELECT id,password FROM account WHERE userId=? AND providerId='credential'").bind(uid).first();
  if(!account?.password||!await password.verify({hash:account.password,password:body.currentPassword}))return err('INVALID_CREDENTIAL',401);
  const row=await db.prepare('SELECT s.id,s.token,s.expiresAt,l.sealed_token,l.placeholder_token,l.token_digest FROM session s LEFT JOIN identity_locked_session l ON l.session_id=s.id AND l.user_id=s.userId WHERE s.id=? AND s.userId=? AND datetime(s.expiresAt)>datetime(?)').bind(target,uid,stamp).first();
  if(!row||action==='/lock'&&row.sealed_token||action==='/unlock'&&!row.sealed_token)return err('DEVICE_UNAVAILABLE',409);
  const n=now(),updated=iso(n),nonce=crypto.randomUUID();
  // Every statement after this successful owner/epoch/password/session claim
  // is scoped to the same immutable target and transactional action nonce.
  const claim='EXISTS(SELECT 1 FROM identity_managed_device_attempt WHERE id=? AND user_id=? AND applied_nonce=?)',args=[attempt,uid,nonce];
  const checking='EXISTS('+TRUST+') AND EXISTS(SELECT 1 FROM identity_signin_policy WHERE user_id=? AND epoch=?) AND EXISTS(SELECT 1 FROM account WHERE id=? AND userId=? AND password=?) AND EXISTS(SELECT 1 FROM session WHERE id=? AND userId=? AND token=? AND datetime(expiresAt)>datetime(?))';
  const statements=[db.prepare('UPDATE identity_managed_device_attempt SET applied_nonce=? WHERE id=? AND user_id=? AND applied_nonce IS NULL AND '+checking).bind(nonce,attempt,uid,uid,sid,n-60000,updated,uid,policy.epoch,account.id,uid,account.password,target,uid,row.token,updated)];
  if(action==='/unlock'){
   const saved=await open(secret,'locked-session-token-v1:'+target,uid,row.sealed_token);
   if(!saved||typeof saved.token!=='string'||saved.token.length<16||saved.token.length>200||await digest(secret,saved.token)!==row.token_digest||row.token!==row.placeholder_token)return err('DEVICE_UNAVAILABLE',409);
   statements.push(db.prepare('UPDATE session SET token=?,updatedAt=? WHERE id=? AND userId=? AND token=? AND '+claim).bind(saved.token,updated,target,uid,row.placeholder_token,...args),
    db.prepare('DELETE FROM identity_locked_session WHERE session_id=? AND user_id=? AND placeholder_token=? AND EXISTS(SELECT 1 FROM session WHERE id=? AND userId=? AND token=?) AND '+claim).bind(target,uid,row.placeholder_token,target,uid,saved.token,...args));
  }else{
   if(action==='/lock'){
    const placeholder='locked_'+hex(random(32)),sealed=await seal(secret,'locked-session-token-v1:'+target,uid,{token:row.token});
    statements.push(db.prepare('INSERT INTO identity_locked_session(session_id,user_id,sealed_token,token_digest,placeholder_token,locked_ms) SELECT ?,?,?,?,?,? WHERE '+claim).bind(target,uid,sealed,await digest(secret,row.token),placeholder,n,...args),
     db.prepare('UPDATE session SET token=?,updatedAt=? WHERE id=? AND userId=? AND token=? AND '+claim).bind(placeholder,updated,target,uid,row.token,...args));
   }
   // Revoke only the target's OAuth and session-bound security proofs; never
   // advance the shared account epoch or evict other trusted devices.
   statements.push(
    db.prepare('UPDATE oauthAccessToken SET revoked=? WHERE userId=? AND sessionId=? AND '+claim).bind(updated,uid,target,...args),
    db.prepare('UPDATE oauthRefreshToken SET revoked=?,rotationReplayResponse=NULL,rotationReplayExpiresAt=NULL WHERE userId=? AND sessionId=? AND '+claim).bind(updated,uid,target,...args),
    db.prepare("DELETE FROM verification WHERE CASE WHEN json_valid(value) THEN json_extract(value,'$.type') END='authorization_code' AND CASE WHEN json_valid(value) THEN json_extract(value,'$.userId') END=? AND CASE WHEN json_valid(value) THEN json_extract(value,'$.sessionId') END=? AND "+claim).bind(uid,target,...args),
    // A pending Mail code might already have been read by target (codes are
    // shared by trusted devices, not recipient-bound). Invalidate currently
    // outstanding requests, not other signed sessions or their trust.
    db.prepare("UPDATE identity_pending_signin SET state='cancelled' WHERE user_id=? AND state='pending' AND "+claim).bind(uid,...args),
    db.prepare("UPDATE identity_qr_request SET state='cancelled' WHERE approver_user_id=? AND approver_session_id=? AND state IN ('pending','approved') AND "+claim).bind(uid,target,...args),
    db.prepare("UPDATE identity_account_password_change SET state='revoked' WHERE user_id=? AND (session_id=? OR inbox_session_id=?) AND state='pending' AND "+claim).bind(uid,target,target,...args),
    db.prepare("UPDATE identity_email_alias_challenge SET state='revoked' WHERE user_id=? AND (session_id=? OR inbox_session_id=?) AND state IN ('pending','sending','sent') AND "+claim).bind(uid,target,target,...args),
    db.prepare('DELETE FROM identity_device_enrollment WHERE user_id=? AND session_id=? AND '+claim).bind(uid,target,...args),
    db.prepare('DELETE FROM identity_legacy_qr_enrollment WHERE user_id=? AND session_id=? AND '+claim).bind(uid,target,...args),
    db.prepare('DELETE FROM identity_trusted_push WHERE user_id=? AND session_id=? AND '+claim).bind(uid,target,...args));
   if(action==='/remove')statements.push(db.prepare('DELETE FROM session WHERE id=? AND userId=? AND '+claim).bind(target,uid,...args));
  }
  const results=await db.batch(statements);
  if(results[0]?.meta?.changes!==1)return err('DEVICE_UNAVAILABLE',409);
  if(action==='/remove'){
   // D1 can count foreign-key cascades in statement meta.changes (trusted
   // rows, sealed lock, token updates, etc.). A strictly scoped positive
   // delete plus authoritative absence of this exact claimed owner session
   // proves removal irrespective of the number of dependent rows affected.
   const changes=results.at(-1)?.meta?.changes;
   if(!Number.isSafeInteger(changes)||changes<1||await db.prepare('SELECT 1 AS ok FROM session WHERE id=? AND userId=?').bind(target,uid).first())return err('DEVICE_UNAVAILABLE',409);
  }else if(results[1]?.meta?.changes!==1||results[2]?.meta?.changes!==1)return err('DEVICE_UNAVAILABLE',409);
  return json({ok:true});
 }catch{return err('DEVICES_UNAVAILABLE',503);}
}
