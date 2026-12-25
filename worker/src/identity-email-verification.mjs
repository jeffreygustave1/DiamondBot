// The only recipient is the authenticated account's existing backup email.
const NO_STORE={"cache-control":"no-store","x-content-type-options":"nosniff"};
const json=(body,status=200)=>Response.json(body,{status,headers:NO_STORE});
const emailOk=value=>typeof value==="string"&&value.length<=254&&/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(value)&&!/[\r\n\0]/.test(value);
const hex=bytes=>[...new Uint8Array(bytes)].map(x=>x.toString(16).padStart(2,"0")).join("");
const randomCode=()=>{const range=1000000,limit=Math.floor(0x100000000/range)*range;const a=new Uint32Array(1);do{crypto.getRandomValues(a)}while(a[0]>=limit);return String(a[0]%range).padStart(6,"0")};
async function digest(secret,id,userId,email,code){
  const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(secret),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
  return hex(await crypto.subtle.sign("HMAC",key,new TextEncoder().encode(JSON.stringify([id,userId,email,code]))));
}
function equal(a,b){if(typeof a!=="string"||typeof b!=="string"||a.length!==b.length)return false;let diff=0;for(let i=0;i<a.length;i++)diff|=a.charCodeAt(i)^b.charCodeAt(i);return diff===0;}
export function createBrevoVerificationSender({apiKey,from,fetcher=fetch}={}){
  if(typeof apiKey!=="string"||apiKey.length<20||!emailOk(from)||/@diamond\.com$/i.test(from))return null;
  return async ({email,code,requestId})=>{
    if(!emailOk(email)||!/^\d{6}$/.test(code)||!/^[-a-f0-9]{36}$/i.test(requestId))return false;
    try{
      const r=await fetcher("https://api.brevo.com/v3/smtp/email",{
        method:"POST",redirect:"manual",signal:AbortSignal.timeout(10000),
        headers:{"api-key":apiKey,"content-type":"application/json",accept:"application/json"},
        body:JSON.stringify({sender:{email:from,name:"DIAMOND Identity"},to:[{email}],subject:"Verify your DIAMOND ID",textContent:"Your DIAMOND verification code is "+code+". It expires in 10 minutes. Never share this code. If you did not request it, ignore this email.",headers:{IdempotencyKey:requestId},tags:["diamond-identity-verification"]})
      });
      if(r.status!==201){console.warn("DIAMOND verification transport rejected",r.status);return false;}
      const result=await r.json();
      return typeof result?.messageId==="string"&&result.messageId.length>0;
    }catch{console.warn("DIAMOND verification transport request failed");return false;}
  };
}
export async function handleEmailVerification(request,{origin,getSession,db,secret,send,now=()=>Date.now()}){
  if(request.method!=="POST")return json({error:"METHOD_NOT_ALLOWED"},405);
  if(request.headers.get("origin")!==origin||request.headers.get("content-type")!=="application/json")return json({error:"FORBIDDEN"},403);
  if(typeof secret!=="string"||secret.length<32||typeof send!=="function")return json({error:"VERIFICATION_UNAVAILABLE"},503);
  const session=await getSession();
  const userId=session?.user?.id,email=session?.user?.email,created=new Date(session?.session?.createdAt??NaN).getTime(),expires=new Date(session?.session?.expiresAt??NaN).getTime(),time=now();
  if(typeof userId!=="string"||!userId||!emailOk(email)||/@diamond\.com$/i.test(email)||!Number.isFinite(created)||!Number.isFinite(expires)||time<created||time-created>15*60*1000||expires<=time)return json({error:"SIGN_IN_AGAIN"},401);
  const action=new URL(request.url).pathname.split("/").at(-1);
  let fields;try{const raw=await request.text();if(raw.length>256)throw Error();fields=JSON.parse(raw);}catch{return json({error:"INVALID_REQUEST"},400);}
  if(!fields||typeof fields!=="object"||Array.isArray(fields))return json({error:"INVALID_REQUEST"},400);
  if(action==="request"){
    if(Object.keys(fields).length!==0)return json({error:"INVALID_REQUEST"},400);
    // Read current email status, never use browser supplied recipient.
    const user=await db.prepare("SELECT emailVerified FROM user WHERE id=? AND email=?").bind(userId,email).first();
    if(!user)return json({error:"SIGN_IN_AGAIN"},401);
    if(user.emailVerified===1||user.emailVerified===true)return json({ok:true,alreadyVerified:true});
    const day=new Date(time).toISOString().slice(0,10),id=crypto.randomUUID(),code=randomCode(),hash=await digest(secret,id,userId,email,code);
    // D1 batch is atomic: reserve one per-account slot and one global daily slot.
    const reserved=await db.batch([
      db.prepare("INSERT OR IGNORE INTO identity_email_budget(day,reserved_count) VALUES(?,0)").bind(day),
      db.prepare("INSERT INTO identity_email_challenge(user_id,challenge_id,email,code_hash,created_ms,expires_ms,attempts,state,day,daily_count) SELECT ?,?,?,?,?,?,0,'reserved',?,1 WHERE (SELECT reserved_count FROM identity_email_budget WHERE day=?)<200 ON CONFLICT(user_id) DO UPDATE SET challenge_id=excluded.challenge_id,email=excluded.email,code_hash=excluded.code_hash,created_ms=excluded.created_ms,expires_ms=excluded.expires_ms,attempts=0,state='reserved',day=excluded.day,daily_count=CASE WHEN identity_email_challenge.day=excluded.day THEN identity_email_challenge.daily_count+1 ELSE 1 END WHERE identity_email_challenge.created_ms<=? AND (identity_email_challenge.day<>excluded.day OR identity_email_challenge.daily_count<5) AND (SELECT reserved_count FROM identity_email_budget WHERE day=excluded.day)<200").bind(userId,id,email,hash,time,time+600000,day,day,time-60000),
      db.prepare("UPDATE identity_email_budget SET reserved_count=reserved_count+1 WHERE day=? AND EXISTS(SELECT 1 FROM identity_email_challenge WHERE user_id=? AND challenge_id=? AND state='reserved')").bind(day,userId,id)
    ]);
    if(reserved[1]?.meta?.changes!==1||reserved[2]?.meta?.changes!==1)return json({error:"TRY_LATER"},429);
    const accepted=await send({email,code,requestId:id});
    const result=await db.prepare("UPDATE identity_email_challenge SET state=? WHERE user_id=? AND challenge_id=? AND state='reserved'").bind(accepted?"sent":"failed",userId,id).run();
    if(!accepted||result.meta?.changes!==1)return json({error:"DELIVERY_UNAVAILABLE"},503);
    return json({ok:true,accepted:true,expiresIn:600});
  }
  if(action!=="confirm"||Object.keys(fields).length!==1||typeof fields.code!=="string"||!/^\d{6}$/.test(fields.code))return json({error:"INVALID_CODE"},400);
  const row=await db.prepare("SELECT challenge_id,code_hash FROM identity_email_challenge WHERE user_id=? AND email=? AND state='sent' AND attempts<5 AND expires_ms>?").bind(userId,email,time).first();
  if(!row)return json({error:"INVALID_OR_EXPIRED_CODE"},400);
  const submitted=await digest(secret,row.challenge_id,userId,email,fields.code);
  if(!equal(submitted,row.code_hash)){
    await db.prepare("UPDATE identity_email_challenge SET attempts=attempts+1 WHERE user_id=? AND challenge_id=? AND state='sent' AND attempts<5 AND expires_ms>?").bind(userId,row.challenge_id,time).run();
    return json({error:"INVALID_OR_EXPIRED_CODE"},400);
  }
  // Both account verification and token consumption must succeed atomically.
  const result=await db.batch([
    db.prepare("UPDATE user SET emailVerified=1,updatedAt=? WHERE id=? AND email=? AND EXISTS(SELECT 1 FROM identity_email_challenge WHERE user_id=? AND challenge_id=? AND email=? AND state='sent' AND attempts<5 AND expires_ms>? AND code_hash=?)").bind(new Date(time).toISOString(),userId,email,userId,row.challenge_id,email,time,submitted),
    db.prepare("UPDATE identity_email_challenge SET state='consumed' WHERE user_id=? AND challenge_id=? AND email=? AND state='sent' AND attempts<5 AND expires_ms>? AND code_hash=? AND EXISTS(SELECT 1 FROM user WHERE id=? AND email=? AND emailVerified=1)").bind(userId,row.challenge_id,email,time,submitted,userId,email)
  ]);
  if(result[0]?.meta?.changes!==1||result[1]?.meta?.changes!==1)return json({error:"INVALID_OR_EXPIRED_CODE"},400);
  return json({ok:true,verified:true});
}
