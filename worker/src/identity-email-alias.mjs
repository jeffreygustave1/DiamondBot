import {generateAuthenticationOptions,verifyAuthenticationResponse} from "@simplewebauthn/server";
const CLOUD="https://diamondcloud.pages.dev",RP="diamondcloud.pages.dev",PREFIX="/api/identity/account/email";
const headers={"cache-control":"private, no-store","x-content-type-options":"nosniff","cross-origin-resource-policy":"same-origin","vary":"Cookie","referrer-policy":"no-referrer"};
const json=(data,status=200)=>Response.json(data,{status,headers});
const fail=(error,status=400)=>json({error},status);
const idOk=v=>typeof v==="string"&&v.length>0&&v.length<=200&&!/[\x00-\x1f\x7f]/.test(v);
const uuid=v=>typeof v==="string"&&/^[a-f0-9-]{36}$/.test(v);
const pwd=v=>typeof v==="string"&&v.length>=1&&v.length<=128;
const digits=v=>typeof v==="string"&&/^\d{6}$/.test(v);
const day=t=>new Date(t).toISOString().slice(0,10);
const iso=t=>new Date(t).toISOString();
const from64=s=>Uint8Array.from(atob(s.replaceAll("-","+").replaceAll("_","/")),x=>x.charCodeAt(0));
const eq=(a,b)=>typeof a==="string"&&typeof b==="string"&&a.length===b.length&&a.split("").reduce((n,c,i)=>n|(c.charCodeAt(0)^b.charCodeAt(i)),0)===0;
const fields=(x,...keys)=>Object.keys(x).length===keys.length&&keys.every(k=>Object.hasOwn(x,k));
async function mac(secret,...parts){const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(secret),{name:"HMAC",hash:"SHA-256"},false,["sign"]);return Array.from(new Uint8Array(await crypto.subtle.sign("HMAC",key,new TextEncoder().encode(JSON.stringify(parts)))),v=>v.toString(16).padStart(2,"0")).join("");}
export function normalizeAliasEmail(value){
 if(typeof value!=="string"||value.length>254)return null;
 const s=value.trim().toLowerCase(),parts=s.split("@");if(parts.length!==2)return null;
 const [local,host]=parts;if(local.length>64||!local||local.startsWith(".")||local.endsWith(".")||local.includes("..")||!/^[a-z0-9.!#$%&'*+/=?^_`{|}~-]+$/.test(local))return null;
 if(!/^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(host)||host==="diamond.com"||host.endsWith(".diamond.com")||/\.(invalid|localhost|local|test|example|internal|onion)$/.test(host))return null;
 return s;
}
const mask=email=>{if(!email)return undefined;const [local,host]=email.split("@");return local.slice(0,1)+"***@"+host;};
const hashFor=(secret,email)=>mac(secret,"diamond-email-alias-lookup-v1",email);
const passwordStamp=(secret,passwordHash)=>mac(secret,"diamond-email-alias-password-v1",passwordHash);
const internalCode=async(secret,r)=>String(BigInt("0x"+await mac(secret,"diamond-email-alias-trusted-proof-v1",r.id,r.user_id,r.session_id,r.action,r.lookup_hash,r.old_alias_hash,r.password_stamp,r.policy_epoch))%1000000n).padStart(6,"0");
const codeHash=(secret,row,code)=>mac(secret,"diamond-email-alias-delivery-code-v1",row.id,row.user_id,row.session_id,row.lookup_hash,code);
const newCode=()=>{const v=new Uint32Array(1);do{crypto.getRandomValues(v)}while(v[0]>=4294000000);return String(v[0]%1000000).padStart(6,"0");};
const LIVE="SELECT 1 FROM session WHERE id=? AND userId=? AND datetime(expiresAt)>datetime(?)";
const TRUST="SELECT 1 FROM identity_active_trusted_session t JOIN session s ON s.id=t.session_id AND s.userId=t.user_id WHERE t.user_id=? AND t.session_id=? AND datetime(s.expiresAt)>datetime(?)";
const SNAPSHOT="((? IS NULL AND NOT EXISTS(SELECT 1 FROM identity_verified_email_alias WHERE user_id=?)) OR EXISTS(SELECT 1 FROM identity_verified_email_alias WHERE user_id=? AND lookup_hash=?))";
const snap=(hash,uid)=>[hash,uid,uid,hash];
const COLLISION="NOT EXISTS(SELECT 1 FROM user WHERE lower(trim(email))=? COLLATE BINARY) AND NOT EXISTS(SELECT 1 FROM identity_verified_email_alias WHERE email_normalized=? AND user_id<>?)";
const crossOriginAssertion=a=>{try{const data=JSON.parse(new TextDecoder().decode(from64(a.response.clientDataJSON)));return data.crossOrigin===true||typeof data.topOrigin!=="undefined";}catch{return true;}};
async function readBody(request){
 const max=24000,n=request.headers.get("content-length");if(!request.body||n&&(!/^\d+$/.test(n)||Number(n)>max))throw Error();
 const r=request.body.getReader(),b=new Uint8Array(max);let p=0;
 try{for(;;){const {value,done}=await r.read();if(done)break;if(p+value.byteLength>max){await r.cancel();throw Error();}b.set(value,p);p+=value.byteLength;}}finally{r.releaseLock();}
 const data=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(b.subarray(0,p)));if(!data||typeof data!=="object"||Array.isArray(data))throw Error();return data;
}
async function rate(db,uid,kind,t){
 const [owner,cap,spacing]={start:[5,200,10000],prove:[25,1000,0],confirm:[25,1000,0]}[kind],today=day(t);
 if(kind==="start"){try{await db.prepare("DELETE FROM identity_email_alias_rate WHERE id IN (SELECT id FROM identity_email_alias_rate WHERE day<? LIMIT 100)").bind(day(t-8*86400000)).run();}catch{}}
 const result=await db.prepare("INSERT INTO identity_email_alias_rate(id,user_id,kind,day,created_ms) SELECT ?,?,?,?,? WHERE (SELECT COUNT(*) FROM identity_email_alias_rate WHERE kind=? AND day=?)<? AND (SELECT COUNT(*) FROM identity_email_alias_rate WHERE user_id=? AND kind=? AND day=?)<? AND NOT EXISTS(SELECT 1 FROM identity_email_alias_rate WHERE user_id=? AND kind=? AND day>=? AND created_ms>?)").bind(crypto.randomUUID(),uid,kind,today,t,kind,today,cap,uid,kind,today,owner,uid,kind,day(t-spacing),t-spacing).run();
 return result.meta?.changes===1;
}
export function createVerifiedEmailAliasLookup({db,enabled=false,secret}={}){
 if(!enabled||typeof secret!=="string"||secret.length<32)return async()=>null;
 return async identifier=>{
  const email=normalizeAliasEmail(identifier);if(!email)return null;
  const hash=await hashFor(secret,email);
  const row=await db.prepare("SELECT user_id,email_normalized,lookup_hash FROM identity_verified_email_alias WHERE lookup_hash=?").bind(hash).first();
  return row?.email_normalized===email?{userId:row.user_id,lookupHash:row.lookup_hash}:null;
 };
}
export function createBrevoEmailAliasSender({apiKey,from,fetcher=fetch}={}){
 if(typeof apiKey!=="string"||apiKey.length<20||!normalizeAliasEmail(from))return null;
 return async({email,code,requestId})=>{
  if(normalizeAliasEmail(email)!==email||!digits(code)||!uuid(requestId))return false;
  try{
   const r=await fetcher("https://api.brevo.com/v3/smtp/email",{method:"POST",redirect:"manual",signal:AbortSignal.timeout(10000),
    headers:{"api-key":apiKey,"content-type":"application/json",accept:"application/json"},
    body:JSON.stringify({sender:{name:"DIAMOND Identity",email:from},to:[{email}],subject:"Verify your DIAMOND sign-in email",textContent:"Your DIAMOND email-link verification code is "+code+". It expires in 5 minutes. This links an optional sign-in email to your existing DIAMOND account; it is not a sign-in or password reset code. If you did not request this, ignore it. Never share this code.",headers:{IdempotencyKey:requestId},tags:["diamond-email-alias-verification"]})});
   if(r.status!==201)return false;const body=await r.json();return typeof body?.messageId==="string"&&body.messageId.length>0;
  }catch{return false;}
 };
}
export async function handleEmailAlias(request,{origin,db,enabled=false,secret,send,getSession,password,nativeVerified,now=()=>Date.now()}){
 const url=new URL(request.url),action=url.pathname.slice(PREFIX.length);
 if(!url.pathname.startsWith(PREFIX)||url.search)return fail("INVALID_REQUEST");
 if(request.headers.has("sec-fetch-site")&&request.headers.get("sec-fetch-site")!=="same-origin")return fail("FORBIDDEN",403);
 if(request.method==="GET"){
  if(request.headers.has("origin")&&request.headers.get("origin")!==origin)return fail("FORBIDDEN",403);
  if(!["","/inbox"].includes(action))return fail("METHOD_NOT_ALLOWED",405);
 }else if(request.method!=="POST")return fail("METHOD_NOT_ALLOWED",405);
 else if(request.headers.get("origin")!==origin||request.headers.get("content-type")!=="application/json")return fail("FORBIDDEN",403);
 if(!enabled||typeof secret!=="string"||secret.length<32)return fail("EMAIL_ALIAS_UNAVAILABLE",503);
 try{
  const session=await getSession(),uid=session?.user?.id,sid=session?.session?.id,t=now(),stamp=iso(t);
  if(!idOk(uid)||!idOk(sid)||session.session.userId!==uid||!await db.prepare(LIVE).bind(sid,uid,stamp).first())return fail("SIGN_IN_REQUIRED",401);
  const user=await db.prepare("SELECT id,email,emailVerified FROM user WHERE id=?").bind(uid).first();
  const native=!!await nativeVerified(uid),backup=[true,1].includes(user?.emailVerified)&&!!normalizeAliasEmail(user?.email);
  if(!user||!native&&!backup)return fail("VERIFIED_ACCOUNT_REQUIRED",403);
  const policy=await db.prepare("SELECT epoch FROM identity_signin_policy WHERE user_id=?").bind(uid).first(),epoch=policy?.epoch??-1;
  const enrolled=await db.prepare("SELECT t.created_ms FROM identity_active_trusted_session t WHERE t.user_id=? AND t.session_id=? AND EXISTS("+TRUST+")").bind(uid,sid,uid,sid,stamp).first(),trusted=!!enrolled&&enrolled.created_ms<=t-60000;
  const nativeKey=native?await db.prepare("SELECT credential_id,credential_key,credential_counter FROM identity_native_account WHERE user_id=?").bind(uid).first():null;
  const proof=nativeKey&&policy?"passkey":backup&&trusted&&policy?"security-mail":"trust-required";
  const alias=await db.prepare("SELECT email_normalized,lookup_hash FROM identity_verified_email_alias WHERE user_id=?").bind(uid).first();
  if(action===""&&request.method==="GET")return json({linked:!!alias,...(alias?{maskedAddress:mask(alias.email_normalized)}:{}),verificationAvailable:typeof send==="function",proof});
  const credential=()=>db.prepare("SELECT id,password FROM account WHERE userId=? AND providerId='credential'").bind(uid).first();
  if(action==="/inbox"&&request.method==="GET"){
   if(!trusted||native||!backup||!policy)return fail("TRUSTED_DEVICE_REQUIRED",403);
   const account=await credential();if(!account?.password)return json({messages:[]});
   const pwdStamp=await passwordStamp(secret,account.password);
   const rows=(await db.prepare("SELECT c.* FROM identity_email_alias_challenge c JOIN session s ON s.id=c.session_id AND s.userId=c.user_id WHERE c.user_id=? AND c.proof='security-mail' AND c.state='pending' AND c.expires_ms>? AND c.attempts<5 AND c.policy_epoch=? AND c.password_stamp=? AND datetime(s.expiresAt)>datetime(?) AND c.created_ms>=? AND (c.session_id<>? OR NOT EXISTS(SELECT 1 FROM identity_active_trusted_session o JOIN session os ON os.id=o.session_id AND os.userId=o.user_id WHERE o.user_id=c.user_id AND o.session_id<>c.session_id AND o.created_ms<=c.created_ms-60000 AND datetime(os.expiresAt)>datetime(?))) ORDER BY c.created_ms DESC LIMIT 3").bind(uid,t,epoch,pwdStamp,stamp,enrolled.created_ms+60000,sid,stamp).all()).results||[];
   const messages=[];
   for(const row of rows){
    if(row.inbox_session_id&&row.inbox_session_id!==sid)continue;
    if(!row.inbox_session_id){
     const seen=await db.prepare("UPDATE identity_email_alias_challenge SET inbox_session_id=? WHERE id=? AND user_id=? AND state='pending' AND expires_ms>? AND inbox_session_id IS NULL AND EXISTS("+TRUST+")").bind(sid,row.id,uid,t,uid,sid,stamp).run();if(seen.meta?.changes!==1)continue;
    }messages.push({challengeId:row.id,code:await internalCode(secret,row),expiresAt:row.expires_ms,purpose:"email-alias"});
   }return json({messages});
  }
  if(request.method!=="POST")return fail("METHOD_NOT_ALLOWED",405);
  if(proof==="trust-required")return fail("TRUSTED_DEVICE_REQUIRED",403);
  if(!password||typeof password.verify!=="function")return fail("EMAIL_ALIAS_UNAVAILABLE",503);
  let body;try{body=await readBody(request);}catch{return fail("INVALID_REQUEST");}
  if(action==="/start"){
   if(!["link","unlink"].includes(body.action)||!(body.action==="link"?fields(body,"action","email","currentPassword"):fields(body,"action","currentPassword"))||!pwd(body.currentPassword))return fail("INVALID_REQUEST");
   const email=body.action==="link"?normalizeAliasEmail(body.email):null;
   if(body.action==="link"&&!email)return fail("INVALID_EMAIL");
   if(body.action==="link"&&typeof send!=="function")return fail("EMAIL_DELIVERY_UNAVAILABLE",503);
   if(body.action==="unlink"&&!alias)return fail("CONTACT_UNAVAILABLE",409);
   if(!await rate(db,uid,"start",t))return fail("TRY_LATER",429);
   const account=await credential();if(!account?.password||!await password.verify({hash:account.password,password:body.currentPassword}))return fail("INVALID_CREDENTIAL",401);
   const hash=email?await hashFor(secret,email):null,old=alias?.lookup_hash??null;
   if(email&&(hash===old||!await db.prepare("SELECT 1 AS ok WHERE "+COLLISION).bind(email,email,uid).first()))return fail("CONTACT_UNAVAILABLE",409);
   const opts=proof==="passkey"?await generateAuthenticationOptions({rpID:RP,userVerification:"required",allowCredentials:[{id:nativeKey.credential_id}]}):null;
   const id=crypto.randomUUID(),expiresAt=t+120000,pwdStamp=await passwordStamp(secret,account.password);
   try{await db.prepare("DELETE FROM identity_email_alias_challenge WHERE id IN (SELECT id FROM identity_email_alias_challenge WHERE expires_ms<? LIMIT 100)").bind(t-86400000).run();}catch{}
   const reserved=await db.prepare("INSERT INTO identity_email_alias_challenge(id,user_id,session_id,action,proof,email_normalized,lookup_hash,old_alias_hash,challenge,password_stamp,policy_epoch,created_ms,expires_ms,state) SELECT ?,?,?,?,?,?,?,?,?,?,?,?,?,'pending' WHERE EXISTS("+LIVE+") AND EXISTS(SELECT 1 FROM account WHERE id=? AND userId=? AND password=?) AND EXISTS(SELECT 1 FROM identity_signin_policy WHERE user_id=? AND epoch=?) AND "+SNAPSHOT+" AND (SELECT COUNT(*) FROM identity_email_alias_challenge WHERE user_id=? AND state IN ('pending','sending','sent') AND expires_ms>?)<3").bind(id,uid,sid,body.action,proof,email,hash,old,opts?.challenge??null,pwdStamp,epoch,t,expiresAt,sid,uid,stamp,account.id,uid,account.password,uid,epoch,...snap(old,uid),uid,t).run();
   return reserved.meta?.changes===1?json({proof,challengeId:id,expiresAt,...(opts?{options:opts}:{})}):fail("TRY_LATER",429);
  }
  if(action!=="/prove"&&action!=="/confirm")return fail("NOT_FOUND",404);
  if(action==="/confirm"){
   if(!fields(body,"challengeId","code")||!uuid(body.challengeId)||!digits(body.code))return fail("INVALID_REQUEST");
   if(!await rate(db,uid,"confirm",t))return fail("TRY_LATER",429);
   const claim=await db.prepare("UPDATE identity_email_alias_challenge SET email_attempts=email_attempts+1 WHERE id=? AND user_id=? AND session_id=? AND action='link' AND proof=? AND policy_epoch=? AND state='sent' AND expires_ms>? AND email_attempts<5 AND EXISTS("+LIVE+")").bind(body.challengeId,uid,sid,proof,epoch,t,sid,uid,stamp).run();
   if(claim.meta?.changes!==1)return fail("INVALID_OR_EXPIRED_CODE");
   const row=await db.prepare("SELECT * FROM identity_email_alias_challenge WHERE id=? AND user_id=? AND session_id=? AND state='sent'").bind(body.challengeId,uid,sid).first(),account=await credential();
   if(!row||!account?.password||!eq(row.password_stamp,await passwordStamp(secret,account.password))||!eq(row.email_code_hash,await codeHash(secret,row,body.code)))return fail("INVALID_OR_EXPIRED_CODE");
   const n=now(),updated=iso(n),nonce=crypto.randomUUID(),condition="EXISTS(SELECT 1 FROM identity_email_alias_challenge WHERE id=? AND user_id=? AND session_id=? AND state='consumed' AND nonce=?)",a=[row.id,uid,sid,nonce];
   const results=await db.batch([
    db.prepare("UPDATE identity_email_alias_challenge SET state='consumed',nonce=?,email_normalized=NULL,email_code_hash=NULL,challenge=NULL WHERE id=? AND user_id=? AND session_id=? AND action='link' AND state='sent' AND expires_ms>? AND email_attempts BETWEEN 1 AND 5 AND email_code_hash=? AND password_stamp=? AND policy_epoch=? AND EXISTS("+LIVE+") AND EXISTS(SELECT 1 FROM account WHERE userId=? AND id=? AND password=?) AND EXISTS(SELECT 1 FROM identity_signin_policy WHERE user_id=? AND epoch=?) AND "+SNAPSHOT+" AND "+COLLISION).bind(nonce,row.id,uid,sid,n,row.email_code_hash,row.password_stamp,epoch,sid,uid,updated,uid,account.id,account.password,uid,epoch,...snap(row.old_alias_hash,uid),row.email_normalized,row.email_normalized,uid),
    db.prepare("INSERT INTO identity_verified_email_alias(user_id,email_normalized,lookup_hash,verified_ms) SELECT ?,?,?,? WHERE "+condition+" ON CONFLICT(user_id) DO UPDATE SET email_normalized=excluded.email_normalized,lookup_hash=excluded.lookup_hash,verified_ms=excluded.verified_ms").bind(uid,row.email_normalized,row.lookup_hash,n,...a),
    ...invalidate(db,uid,epoch,condition,a,row.id)
   ]);
   if(results[0]?.meta?.changes!==1||results[1]?.meta?.changes!==1)return fail("CONTACT_UNAVAILABLE",409);
   return json({ok:true,linked:true,maskedAddress:mask(row.email_normalized)});
  }
  const proofField=proof==="passkey"?"assertion":"code";
  if(!fields(body,"challengeId","currentPassword",proofField)||!uuid(body.challengeId)||!pwd(body.currentPassword))return fail("INVALID_REQUEST");
  if(!await rate(db,uid,"prove",t))return fail("TRY_LATER",429);
  const attempted=await db.prepare("UPDATE identity_email_alias_challenge SET attempts=attempts+1 WHERE id=? AND user_id=? AND session_id=? AND proof=? AND policy_epoch=? AND state='pending' AND expires_ms>? AND attempts<5 AND EXISTS("+LIVE+")").bind(body.challengeId,uid,sid,proof,epoch,t,sid,uid,stamp).run();
  if(attempted.meta?.changes!==1)return fail("INVALID_OR_EXPIRED_PROOF");
  const row=await db.prepare("SELECT * FROM identity_email_alias_challenge WHERE id=? AND user_id=? AND session_id=? AND state='pending'").bind(body.challengeId,uid,sid).first(),account=await credential();
  if(!row||!account?.password||!eq(row.password_stamp,await passwordStamp(secret,account.password))||!await password.verify({hash:account.password,password:body.currentPassword}))return fail("INVALID_OR_EXPIRED_PROOF");
  let counter=null;
  if(proof==="security-mail"){
   if(!trusted||!row.inbox_session_id||!await db.prepare(TRUST).bind(uid,row.inbox_session_id,stamp).first()||!digits(body.code)||!eq(body.code,await internalCode(secret,row)))return fail("INVALID_OR_EXPIRED_PROOF");
  }else{
   if(!body.assertion||body.assertion.id!==nativeKey.credential_id||crossOriginAssertion(body.assertion))return fail("INVALID_OR_EXPIRED_PROOF");
   let result;try{result=await verifyAuthenticationResponse({response:body.assertion,expectedChallenge:row.challenge,expectedOrigin:CLOUD,expectedRPID:RP,requireUserVerification:true,credential:{id:nativeKey.credential_id,publicKey:from64(nativeKey.credential_key),counter:nativeKey.credential_counter}});}catch{}
   if(!result?.verified||!result.authenticationInfo?.userVerified)return fail("INVALID_OR_EXPIRED_PROOF");
   counter=result.authenticationInfo.newCounter;
  }
  const n=now(),updated=iso(n),nonce=crypto.randomUUID(),contactGuard=row.action==="link"?" AND "+COLLISION:"",contactArgs=row.action==="link"?[row.email_normalized,row.email_normalized,uid]:[];
  const ownerGuard=proof==="passkey"?" AND EXISTS(SELECT 1 FROM identity_native_account WHERE user_id=? AND credential_id=? AND credential_key=? AND credential_counter=?)":" AND EXISTS("+TRUST+") AND EXISTS("+TRUST+") AND inbox_session_id=?";
  const ownerArgs=proof==="passkey"?[uid,nativeKey.credential_id,nativeKey.credential_key,nativeKey.credential_counter]:[uid,sid,updated,uid,row.inbox_session_id,updated,row.inbox_session_id];
  const guard="id=? AND user_id=? AND session_id=? AND proof=? AND policy_epoch=? AND state='pending' AND expires_ms>? AND attempts BETWEEN 1 AND 5 AND password_stamp=? AND EXISTS("+LIVE+") AND EXISTS(SELECT 1 FROM account WHERE userId=? AND id=? AND password=?) AND EXISTS(SELECT 1 FROM identity_signin_policy WHERE user_id=? AND epoch=?) AND "+SNAPSHOT+ownerGuard+contactGuard;
  const guardArgs=[row.id,uid,sid,proof,epoch,n,row.password_stamp,sid,uid,updated,uid,account.id,account.password,uid,epoch,...snap(row.old_alias_hash,uid),...ownerArgs,...contactArgs];
  const nextState=row.action==="unlink"?"consumed":"sending",condition="EXISTS(SELECT 1 FROM identity_email_alias_challenge WHERE id=? AND user_id=? AND session_id=? AND state='"+nextState+"' AND nonce=?)",a=[row.id,uid,sid,nonce];
  const changeCounter=proof==="passkey"?[db.prepare("UPDATE identity_native_account SET credential_counter=?,verified_device_ms=? WHERE user_id=? AND credential_id=? AND credential_counter=? AND "+condition).bind(counter,n,uid,nativeKey.credential_id,nativeKey.credential_counter,...a)]:[];
  if(row.action==="unlink"){
   const results=await db.batch([
    db.prepare("UPDATE identity_email_alias_challenge SET state='consumed',nonce=?,challenge=NULL,email_normalized=NULL,email_code_hash=NULL WHERE "+guard).bind(nonce,...guardArgs),
    db.prepare("DELETE FROM identity_verified_email_alias WHERE user_id=? AND lookup_hash=? AND "+condition).bind(uid,row.old_alias_hash,...a),
    ...changeCounter,...invalidate(db,uid,epoch,condition,a,row.id)
   ]);
   return results[0]?.meta?.changes===1&&results[1]?.meta?.changes===1?json({ok:true,linked:false}):fail("CONTACT_UNAVAILABLE",409);
  }
  if(typeof send!=="function")return fail("EMAIL_DELIVERY_UNAVAILABLE",503);
  const code=newCode(),emailHash=await codeHash(secret,row,code),expiresAt=n+300000,today=day(n);
  const reserved=await db.batch([
   db.prepare("INSERT OR IGNORE INTO identity_email_budget(day,reserved_count) VALUES(?,0)").bind(today),
   db.prepare("UPDATE identity_email_alias_challenge SET state='sending',nonce=?,email_code_hash=?,challenge=NULL,expires_ms=? WHERE "+guard+" AND (SELECT reserved_count FROM identity_email_budget WHERE day=?)<200").bind(nonce,emailHash,expiresAt,...guardArgs,today),
   db.prepare("UPDATE identity_email_budget SET reserved_count=reserved_count+1 WHERE day=? AND "+condition).bind(today,...a),
   ...changeCounter
  ]);
  if(reserved[1]?.meta?.changes!==1||reserved[2]?.meta?.changes!==1)return fail("TRY_LATER",429);
  const accepted=await send({email:row.email_normalized,code,requestId:row.id});
  const result=await db.prepare("UPDATE identity_email_alias_challenge SET state=?,email_normalized=CASE WHEN ? THEN email_normalized ELSE NULL END,email_code_hash=CASE WHEN ? THEN email_code_hash ELSE NULL END WHERE id=? AND user_id=? AND session_id=? AND state='sending' AND nonce=?").bind(accepted?"sent":"failed",accepted?1:0,accepted?1:0,row.id,uid,sid,nonce).run();
  if(!accepted||result.meta?.changes!==1)return fail("EMAIL_DELIVERY_UNAVAILABLE",503);
  return json({ok:true,verificationRequired:true,expiresAt,maskedAddress:mask(row.email_normalized)});
 }catch{return fail("EMAIL_ALIAS_UNAVAILABLE",503);}
}
// Binding update/unlink to the policy epoch cancels all old alias-started
// pending login stages without signing out current trusted/recovery devices.
function invalidate(db,uid,epoch,condition,a,id){
 return [
  db.prepare("UPDATE identity_signin_policy SET epoch=epoch+1 WHERE user_id=? AND epoch=? AND "+condition).bind(uid,epoch,...a),
  db.prepare("DELETE FROM identity_pending_signin WHERE user_id=? AND "+condition).bind(uid,...a),
  db.prepare("DELETE FROM identity_native_return WHERE user_id=? AND "+condition).bind(uid,...a),
  db.prepare("DELETE FROM identity_native_recovery WHERE user_id=? AND "+condition).bind(uid,...a),
  db.prepare("DELETE FROM identity_session_grant WHERE user_id=? AND "+condition).bind(uid,...a),
  db.prepare("UPDATE identity_email_alias_challenge SET state='revoked',email_normalized=NULL,email_code_hash=NULL,challenge=NULL WHERE user_id=? AND id<>? AND state IN ('pending','sending','sent') AND "+condition).bind(uid,id,...a)
 ];
}
