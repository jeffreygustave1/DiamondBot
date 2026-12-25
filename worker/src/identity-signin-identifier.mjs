// Public password sign-in accepts the complete cosmetic DIAMOND ID address or
// an actual external email. Staged compatibility accepts existing bare handles
// until the explicit strict flag is set; signup/internal Better Auth username
// calls remain bare. No automatic suffix appending at any public lane.
const HANDLE=/^[a-z0-9._-]{3,32}$/i;
const DIAMOND=/^([a-z0-9._-]{3,32})@diamond\.com$/i;
export function parsePublicSignInIdentifier(value,{allowExternal=true,requireFull=true}={}){
 if(typeof value!=="string"||value.length>254)return {error:"INVALID_SIGN_IN_IDENTIFIER"};
 const source=value.trim(),lower=source.toLowerCase(),match=DIAMOND.exec(source);
 // DIAMOND IDs are internal handles, not SMTP addresses. The public strict
 // convention intentionally requires the literal @Diamond.com suffix. Keep
 // matching all reserved variants before external-email lookup so malformed
 // cosmetic IDs can never be interpreted as a verified backup email.
 if(match){
  if(requireFull&&!source.endsWith("@Diamond.com"))return {error:"FULL_DIAMOND_ID_REQUIRED"};
  return {kind:"diamond",username:match[1].toLowerCase()};
 }
 if(!source.includes("@")&&HANDLE.test(source))return requireFull?{error:"FULL_DIAMOND_ID_REQUIRED"}:{kind:"diamond",username:lower};
 if(!allowExternal&&source.includes("@"))return {error:"FULL_DIAMOND_ID_REQUIRED"};
 // Never treat an invalid DIAMOND ID or internal placeholder as external
 // email. Preserve existing primary email syntax/case-insensitive lookup.
 if(!allowExternal||/@(?:diamond\.com|identity\.diamond\.invalid)$/i.test(lower)||/[\x00-\x1f\x7f]/.test(source)||!(/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(source)))return {error:"INVALID_SIGN_IN_IDENTIFIER"};
 return {kind:"email",email:lower};
}
export const publicIdentifierMessage=code=>code==="FULL_DIAMOND_ID_REQUIRED"?"Enter your full DIAMOND ID, including the exact suffix @Diamond.com.":"Enter a valid DIAMOND ID or external email address.";
const reply=(code,status=400)=>Response.json({error:code,code,message:publicIdentifierMessage(code)},{status,headers:{"cache-control":"no-store","x-content-type-options":"nosniff"}});
const MAX_BODY=24000;
async function readText(request){
 const contentLength=request.headers.get("content-length");
 if(!request.body||contentLength&&(!/^\d+$/.test(contentLength)||Number(contentLength)>MAX_BODY))throw Error();
 const reader=request.body.getReader(),bytes=new Uint8Array(MAX_BODY);let n=0;
 try{for(;;){const {done,value}=await reader.read();if(done)break;if(n+value.byteLength>MAX_BODY){await reader.cancel();throw Error();}bytes.set(value,n);n+=value.byteLength;}}finally{reader.releaseLock();}
 return new TextDecoder("utf-8",{fatal:true}).decode(bytes.subarray(0,n));
}
function directPath(path){
 try{
  const decoded=decodeURIComponent(path).replace(/\/+$/,"").toLowerCase();
  if(decoded==="/api/auth/sign-in/username"||decoded==="/api/auth/sign-in/email")return decoded;
 }catch{}
 return null;
}
// ONLY used at the public Worker boundary. Internal native bootstrap/resume
// invokes auth.handler itself, with the already validated bare username.
export async function preparePublicPasswordSignIn(request,{requireFull=true}={}){
 const url=new URL(request.url),route=directPath(url.pathname);
 if(request.method!=="POST"||!route)return {request};
 const mime=(request.headers.get("content-type")??"").split(";")[0].trim().toLowerCase();
 if(!["application/json","application/x-www-form-urlencoded"].includes(mime))return {response:reply("INVALID_SIGN_IN_IDENTIFIER",415)};
 try{
  const text=await readText(request);let payload;
  if(mime==="application/json"){
   payload=JSON.parse(text);if(!payload||typeof payload!=="object"||Array.isArray(payload))return {response:reply("INVALID_SIGN_IN_IDENTIFIER")};
  }else{
   const params=new URLSearchParams(text);if(new Set(params.keys()).size!==[...params.keys()].length)return {response:reply("INVALID_SIGN_IN_IDENTIFIER")};
   payload=Object.fromEntries(params);
  }
  const usernameRoute=route.endsWith("/username"),source=payload[usernameRoute?"username":"email"];
  const parsed=parsePublicSignInIdentifier(source,{allowExternal:!usernameRoute,requireFull});
  if(parsed.error)return {response:reply(parsed.error)};
  // Normalize the full address only inside the trusted public boundary.
  // Preserve Better Auth OAuth query, callback, rememberMe and other fields.
  if(parsed.kind==="diamond"){
   url.pathname="/api/auth/sign-in/username";
   delete payload.email;payload.username=parsed.username;
  }else{
   url.pathname="/api/auth/sign-in/email";
   delete payload.username;payload.email=parsed.email;
  }
  const headers=new Headers(request.headers);headers.delete("content-length");
  const body=mime==="application/json"?JSON.stringify(payload):new URLSearchParams(payload).toString();
  return {request:new Request(url,{method:"POST",headers,body,redirect:request.redirect})};
 }catch{return {response:reply("INVALID_SIGN_IN_IDENTIFIER")};}
}
