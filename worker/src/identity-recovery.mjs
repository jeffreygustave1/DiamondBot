const json=(body,status=200)=>Response.json(body,{status,headers:{"cache-control":"no-store","x-content-type-options":"nosniff","referrer-policy":"no-referrer"}});
const originCloud="https://diamondcloud.pages.dev";
const eligible=email=>typeof email==="string"&&email.length<=254&&/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)&&!/@diamond\.com$/i.test(email);
const generic=()=>json({ok:true,message:"If an eligible verified account exists, a recovery email will be sent."},202);
async function key(secret,kind,value){const k=await crypto.subtle.importKey("raw",new TextEncoder().encode(secret),{name:"HMAC",hash:"SHA-256"},false,["sign"]);return kind+":"+Array.from(new Uint8Array(await crypto.subtle.sign("HMAC",k,new TextEncoder().encode(JSON.stringify([kind,value])))),x=>x.toString(16).padStart(2,"0")).join("");}
async function rate(db,scope,bucket,max){
 const result=await db.prepare("INSERT INTO identity_recovery_rate(scope,bucket,count) VALUES(?,?,1) ON CONFLICT(scope,bucket) DO UPDATE SET count=count+1 WHERE count<?").bind(scope,bucket,max).run();
 return result.meta?.changes===1;
}
export function createBrevoRecoverySender({apiKey,from,fetcher=fetch}={}){
 if(typeof apiKey!=="string"||apiKey.length<20||!eligible(from))return null;
 return async ({user,token})=>{
  if(!user?.emailVerified||!eligible(user.email)||typeof token!=="string"||!(/^[A-Za-z0-9_-]{20,128}$/).test(token))return false;
  const link=originCloud+"/reset-password#token="+encodeURIComponent(token);
  try{
   const r=await fetcher("https://api.brevo.com/v3/smtp/email",{method:"POST",redirect:"manual",signal:AbortSignal.timeout(10000),headers:{"api-key":apiKey,"content-type":"application/json",accept:"application/json"},body:JSON.stringify({sender:{name:"DIAMOND Identity",email:from},to:[{email:user.email}],subject:"Reset your DIAMOND password",textContent:"Use this private link within 10 minutes to reset your DIAMOND password: "+link+"\nIf you did not request this, ignore this email. Never share this link.",tags:["diamond-password-recovery"]})});
   if(r.status!==201){console.warn("DIAMOND verification transport rejected",r.status);return false;}
   return typeof (await r.json())?.messageId==="string";
  }catch{console.warn("DIAMOND recovery transport request failed");return false;}
 };
}
export async function handleIdentityRecovery(request,{origin,db,secret,enabled,edgeLimit,ip,queue,issueReset,resetPassword,now=()=>Date.now()}){
 if(request.method!=="POST")return json({error:"METHOD_NOT_ALLOWED"},405);
 if(request.headers.get("origin")!==origin||request.headers.get("content-type")!=="application/json")return json({error:"FORBIDDEN"},403);
 if(!enabled||typeof edgeLimit!=="function"||typeof secret!=="string"||secret.length<32)return json({error:"RECOVERY_UNAVAILABLE"},503);
 let fields;try{const raw=await request.text();if(raw.length>1024)throw Error();fields=JSON.parse(raw);}catch{return json({error:"INVALID_REQUEST"},400);}
 if(!fields||typeof fields!=="object"||Array.isArray(fields))return json({error:"INVALID_REQUEST"},400);
 const action=new URL(request.url).pathname.split("/").at(-1);
 if(typeof ip!=="string"||!ip||ip.length>64||!/^[0-9a-f.:]+$/i.test(ip))return json({error:"RECOVERY_UNAVAILABLE"},503);
 const t=now(),min=Math.floor(t/60000),day=Math.floor(t/86400000),net=await key(secret,action==="reset"?"reset-net":"request-net",ip);
 // Fail closed if the edge limiter is absent or fails. Bound all callers per
 // location before touching D1; the stricter persistent budgets still apply.
 try{
  const edge=(await edgeLimit("recovery:"+action)).success&&(await edgeLimit(net)).success;
  if(!edge)return action==="request"?generic():json({error:"TRY_LATER"},429);
 }catch{return json({error:"RECOVERY_UNAVAILABLE"},503);}
 // Global network bucket protects the database and the email provider.
 if(!await rate(db,action==="reset"?"global-reset":"global-request",day,action==="reset"?500:2000)||!await rate(db,net,min,10))return action==="request"?generic():json({error:"TRY_LATER"},429);
 // Remove bounded stale rate counters only; do not delete any identity material.
 await db.prepare("DELETE FROM identity_recovery_rate WHERE rowid IN (SELECT rowid FROM identity_recovery_rate WHERE (scope LIKE 'request-net:%' OR scope LIKE 'reset-net:%') AND bucket<? LIMIT 50)").bind(min-1440).run();
 await db.prepare("DELETE FROM identity_recovery_rate WHERE rowid IN (SELECT rowid FROM identity_recovery_rate WHERE scope LIKE 'account:%' AND bucket<? LIMIT 50)").bind(day-2).run();
 if(action==="reset"){
  if(Object.keys(fields).length!==2||typeof fields.token!=="string"||!(/^[A-Za-z0-9_-]{20,128}$/).test(fields.token)||typeof fields.newPassword!=="string"||fields.newPassword.length<12||fields.newPassword.length>128)return json({error:"INVALID_REQUEST"},400);
  try{const r=await resetPassword({token:fields.token,newPassword:fields.newPassword});return r?.status===true?json({ok:true}):json({error:"INVALID_OR_EXPIRED_LINK"},400);}catch{return json({error:"INVALID_OR_EXPIRED_LINK"},400);}
 }
 if(action!=="request"||Object.keys(fields).length!==1||typeof fields.identifier!=="string"||fields.identifier.length>254)return json({error:"INVALID_REQUEST"},400);
 const raw=fields.identifier.trim().toLowerCase(),identifier=raw.replace(/@diamond\.com$/i,"");
 if(!eligible(raw)&&!(/^[a-z0-9._-]{3,32}$/).test(identifier))return generic();
 const account=await db.prepare("SELECT id,email FROM user WHERE emailVerified=1 AND (email=? OR username=? COLLATE NOCASE) AND EXISTS(SELECT 1 FROM account WHERE userId=user.id AND providerId='credential' AND length(coalesce(password,''))>0) LIMIT 2").bind(raw,identifier).all();
 if(account.results?.length!==1||!eligible(account.results[0].email))return generic();
 const user=account.results[0],accountKey=await key(secret,"account",user.id);
 if(!await rate(db,accountKey,day,3))return generic();
 const iso=new Date(t).toISOString().slice(0,10);
 const budget=await db.batch([db.prepare("INSERT OR IGNORE INTO identity_email_budget(day,reserved_count) VALUES(?,0)").bind(iso),db.prepare("UPDATE identity_email_budget SET reserved_count=reserved_count+1 WHERE day=? AND reserved_count<200").bind(iso)]);
 if(budget[1].meta?.changes!==1)return generic();
 // Return the same response before the provider call, including on delivery failure.
 queue(Promise.resolve().then(()=>issueReset({email:user.email})).catch(()=>undefined));
 return generic();
}
