import {isIP} from "node:net";
import {normalizeAliasEmail} from "./identity-email-alias.mjs";
const headers={"cache-control":"no-store","x-content-type-options":"nosniff","referrer-policy":"no-referrer"};
const json=(body,status=200)=>Response.json(body,{status,headers});
const generic=()=>json({ok:true,message:"If this email is a verified DIAMOND contact, your DIAMOND ID will be sent to it."},202);
const fail=(error,status=400)=>json({error},status);
const usernameOk=v=>typeof v==="string"&&/^[A-Za-z0-9._-]{3,32}$/.test(v);
const uuidOk=v=>typeof v==="string"&&/^[a-f0-9-]{36}$/.test(v);
const hashOk=v=>typeof v==="string"&&/^[a-f0-9]{64}$/.test(v);
const idOk=v=>typeof v==="string"&&v.length>0&&v.length<=200&&!/[\x00-\x1f\x7f]/.test(v);
const dayOf=t=>new Date(t).toISOString().slice(0,10);
const CREDENTIAL="EXISTS(SELECT 1 FROM account a WHERE a.userId=u.id AND a.providerId='credential' AND length(coalesce(a.password,''))>0)";
const VERIFIED="(u.emailVerified=1 OR EXISTS(SELECT 1 FROM identity_native_account n WHERE n.user_id=u.id))";
const PRIMARY="u.emailVerified=1 AND lower(trim(u.email))=? COLLATE BINARY AND "+CREDENTIAL;
const ALIAS="a.email_normalized=? COLLATE BINARY AND a.lookup_hash=? AND "+VERIFIED+" AND "+CREDENTIAL;
async function key(secret,kind,value){
 const k=await crypto.subtle.importKey("raw",new TextEncoder().encode(secret),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
 return Array.from(new Uint8Array(await crypto.subtle.sign("HMAC",k,new TextEncoder().encode(JSON.stringify(["diamond-forgot-id-v1",kind,value])))),x=>x.toString(16).padStart(2,"0")).join("");
}
function networkKey(ip){
 if(typeof ip!=="string"||ip.length>64)return null;
 const version=isIP(ip);if(version===4)return "ipv4:"+ip;if(version!==6)return null;
 const lower=ip.toLowerCase();
 if(lower.startsWith("::ffff:")&&isIP(lower.slice(7))===4)return "ipv4:"+lower.slice(7);
 if(lower.includes("."))return null;
 const halves=lower.split("::"),left=halves[0]?halves[0].split(":"):[],right=halves.length===2&&halves[1]?halves[1].split(":"):[];
 const groups=halves.length===2?[...left,...Array(8-left.length-right.length).fill("0"),...right]:left;
 return groups.length===8?"ipv6:"+groups.slice(0,4).map(x=>parseInt(x,16).toString(16)).join(":"):null;
}
async function bodyOf(request){
 const max=1024,len=request.headers.get("content-length");
 if(!request.body||len&&(!/^\d+$/.test(len)||Number(len)>max))throw Error();
 const reader=request.body.getReader(),bytes=new Uint8Array(max);let n=0;
 try{for(;;){const {done,value}=await reader.read();if(done)break;if(n+value.byteLength>max){await reader.cancel();throw Error();}bytes.set(value,n);n+=value.byteLength;}}finally{reader.releaseLock();}
 const out=JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(bytes.subarray(0,n)));
 if(!out||typeof out!=="object"||Array.isArray(out)||Object.keys(out).length!==1||!Object.hasOwn(out,"email")||typeof out.email!=="string"||out.email.length>254)throw Error();
 return out;
}
const configured=({enabled,secret,send,edgeLimit})=>enabled===true&&typeof secret==="string"&&secret.length>=32&&typeof send==="function"&&typeof edgeLimit==="function";
export function createBrevoIdRecoverySender({apiKey,from,fetcher=fetch}={}){
 if(typeof apiKey!=="string"||apiKey.length<20||!normalizeAliasEmail(from))return null;
 return async({email,username,requestId})=>{
  if(typeof email!=="string"||email.trim()!==email||!normalizeAliasEmail(email)||!usernameOk(username)||!uuidOk(requestId))return false;
  try{
   const response=await fetcher("https://api.brevo.com/v3/smtp/email",{method:"POST",redirect:"manual",signal:AbortSignal.timeout(10000),headers:{"api-key":apiKey,"content-type":"application/json",accept:"application/json"},
    body:JSON.stringify({sender:{name:"DIAMOND Identity",email:from},to:[{email}],subject:"Your DIAMOND ID",textContent:"Your DIAMOND sign-in ID is "+username+"@Diamond.com. This is an account identifier only, not a password or an external mailbox. Sign in at https://diamondcloud.pages.dev using your existing password and normal DIAMOND verification. This message does not change your password, verify a new device, or provide a recovery code. If you did not request it, ignore it.",headers:{IdempotencyKey:requestId},tags:["diamond-id-reminder"]})});
   if(response.status!==201)return false;
   const data=await response.json();return typeof data?.messageId==="string"&&data.messageId.length>0;
  }catch{return false;}
 };
}
const rate=(db,scope,bucket,cap)=>db.prepare("INSERT INTO identity_id_recovery_rate(scope,bucket,count) VALUES(?,?,1) ON CONFLICT(scope,bucket) DO UPDATE SET count=count+1 WHERE count<?").bind(scope,bucket,cap);
async function contactOwner(db,email,resolveEmailAlias){
 // Primary addresses are actual verified contacts, not cosmetic @Diamond.com IDs.
 const rows=(await db.prepare("SELECT u.id,u.username,u.email AS recipient FROM user u WHERE "+PRIMARY+" LIMIT 2").bind(email).all()).results||[];
 if(rows.length===1&&idOk(rows[0].id)&&usernameOk(rows[0].username)&&normalizeAliasEmail(rows[0].recipient)===email&&rows[0].recipient.trim()===rows[0].recipient)return {...rows[0],kind:"primary"};
 if(rows.length!==0)return null;
 const alias=await resolveEmailAlias(email);
 if(!alias||!idOk(alias.userId)||!hashOk(alias.lookupHash))return null;
 const row=await db.prepare("SELECT u.id,u.username,a.email_normalized AS recipient FROM user u JOIN identity_verified_email_alias a ON a.user_id=u.id WHERE "+ALIAS+" AND u.id=?").bind(email,alias.lookupHash,alias.userId).first();
 return row&&idOk(row.id)&&usernameOk(row.username)&&row.recipient===email?{...row,kind:"alias",lookupHash:alias.lookupHash}:null;
}
const contactGuard=owner=>owner.kind==="primary"?"SELECT 1 FROM user u WHERE u.id=? AND u.username=? AND u.email=? AND "+PRIMARY:
 "SELECT 1 FROM user u JOIN identity_verified_email_alias a ON a.user_id=u.id WHERE u.id=? AND u.username=? AND "+ALIAS;
const contactArgs=(owner,email)=>owner.kind==="primary"?[owner.id,owner.username,owner.recipient,email]:[owner.id,owner.username,email,owner.lookupHash];
async function deliverIfEligible({db,secret,email,resolveEmailAlias,send,now}){
 try{
  const owner=await contactOwner(db,email,resolveEmailAlias);
  if(!owner)return;
  const t=now(),day=dayOf(t),op=crypto.randomUUID(),ownerHash=await key(secret,"account",owner.id),guard=contactGuard(owner),args=contactArgs(owner,email);
  // Atomic authorization snapshot + per-owner reminder cap + shared email
  // provider reservation. No quota refund, even when delivery fails.
  const reserved=await db.batch([
   db.prepare("INSERT OR IGNORE INTO identity_email_budget(day,reserved_count) VALUES(?,0)").bind(day),
   db.prepare("INSERT INTO identity_id_recovery_dispatch(operation_id,owner_hash,day,created_ms) SELECT ?,?,?,? WHERE EXISTS("+guard+") AND (SELECT reserved_count FROM identity_email_budget WHERE day=?)<200 AND (SELECT COUNT(*) FROM identity_id_recovery_dispatch WHERE owner_hash=? AND day=?)<2").bind(op,ownerHash,day,t,...args,day,ownerHash,day),
   db.prepare("UPDATE identity_email_budget SET reserved_count=reserved_count+1 WHERE day=? AND EXISTS(SELECT 1 FROM identity_id_recovery_dispatch WHERE operation_id=? AND owner_hash=?)").bind(day,op,ownerHash)
  ]);
  if(reserved[1]?.meta?.changes!==1||reserved[2]?.meta?.changes!==1)return;
  // Repeat exact immutable owner + ID + verified recipient check just before
  // outbound delivery. Never fall back to a different/old contact.
  if(!await db.prepare(guard).bind(...args).first())return;
  await send({email:owner.recipient,username:owner.username,requestId:op});
 }catch{} // Same public response; no address/ID/provider body logged.
}
export async function handleIdRecovery(request,{origin,db,enabled=false,secret,send,edgeLimit,queue,ip,resolveEmailAlias=async()=>null,now=()=>Date.now()}={}){
 const url=new URL(request.url);
 if(url.search)return fail("INVALID_REQUEST");
 if(url.pathname.endsWith("/capability")){
  if(request.method!=="GET")return fail("METHOD_NOT_ALLOWED",405);
  return json({idRecoveryEnabled:configured({enabled,secret,send,edgeLimit})});
 }
 if(request.method!=="POST")return fail("METHOD_NOT_ALLOWED",405);
 if(request.headers.get("origin")!==origin||request.headers.get("content-type")!=="application/json"||(request.headers.has("sec-fetch-site")&&request.headers.get("sec-fetch-site")!=="same-origin"))return fail("FORBIDDEN",403);
 if(!configured({enabled,secret,send,edgeLimit})||typeof queue!=="function")return fail("ID_RECOVERY_UNAVAILABLE",503);
 let fields;try{fields=await bodyOf(request);}catch{return fail("INVALID_REQUEST");}
 // Invalid/reserved addresses, including cosmetic @Diamond.com, produce the
 // same response as an unknown contact. No external send and no account lookup.
 const email=normalizeAliasEmail(fields.email);
 const net=networkKey(ip);if(!net)return fail("ID_RECOVERY_UNAVAILABLE",503);
 try{
  const networkHash=await key(secret,"network",net);
  // Edge and persistent global/network caps are independent of any known user.
  if(!(await edgeLimit("id-recovery-global")).success||!(await edgeLimit("id-recovery:"+networkHash)).success)return generic();
  const t=now(),min=Math.floor(t/60000),day=Math.floor(t/86400000);
  const result=await db.batch([rate(db,"global-day",day,1000),rate(db,"net:"+networkHash,min,10)]);
  if(result.some(r=>r?.meta?.changes!==1))return generic();
  if(!email)return generic();
  const contactHash=await key(secret,"contact",email);
  if((await rate(db,"contact:"+contactHash,day,3).run()).meta?.changes!==1)return generic();
  // Bounded housekeeping of keyed counters/delivery reservations; never
  // retain a raw address or ID. Current quota counters are never refunded.
  try{await db.batch([
   db.prepare("DELETE FROM identity_id_recovery_rate WHERE rowid IN (SELECT rowid FROM identity_id_recovery_rate WHERE scope LIKE 'net:%' AND bucket<? LIMIT 100)").bind(min-1440),
   db.prepare("DELETE FROM identity_id_recovery_rate WHERE rowid IN (SELECT rowid FROM identity_id_recovery_rate WHERE (scope LIKE 'contact:%' OR scope='global-day') AND bucket<? LIMIT 100)").bind(day-8),
   db.prepare("DELETE FROM identity_id_recovery_dispatch WHERE operation_id IN (SELECT operation_id FROM identity_id_recovery_dispatch WHERE day<? LIMIT 100)").bind(dayOf(t-8*86400000))
  ]);}catch{}
  // Queue ALL eligible-looking inputs, unknown and known alike. Return the
  // identical public acknowledgment before contact lookup/provider response.
  queue(Promise.resolve().then(()=>deliverIfEligible({db,secret,email,resolveEmailAlias,send,now})).catch(()=>undefined));
  return generic();
 }catch{return generic();}
}
