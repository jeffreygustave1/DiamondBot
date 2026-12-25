// Detached Cloud Identity continuation. Legacy Bot and unconfigured Cloud fail closed.
import {verifyOAuthQueryParams} from "@better-auth/oauth-provider";
import {cloudPasswordCandidate,CLOUD_ORIGIN} from "./cloud-candidate-policy.mjs";
const fixtureOrigin="https://127.0.0.1:18791";
const fixtureClient="cloud-canary-client-00000000000000001", fixtureRedirect="https://cloud-rp.example.invalid/callback";
const fixedPath="/api/auth/oauth2/authorize", cookieName="__Secure-cloud_identity_pending";
const required=["response_type","client_id","redirect_uri","scope","state","nonce","code_challenge","code_challenge_method"];
const die=(status:number)=>Response.json({error:"CANARY_CONTINUATION_DENIED"},{status,headers:{"cache-control":"no-store"}});
const digest=async(value:string)=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(value))),x=>x.toString(16).padStart(2,"0")).join("");
export async function cloudCanaryContinuation(request:Request,env:any,auth:any):Promise<Response|null>{
 const u=new URL(request.url);if(!u.pathname.startsWith("/api/identity/cloud/"))return null;
 const local=env.CLOUD_IDENTITY_CONTINUATION_CANARY==="local-fixture-only"&&env.APP_ORIGIN===fixtureOrigin&&u.origin===fixtureOrigin;
 const candidate=u.origin===CLOUD_ORIGIN?cloudPasswordCandidate(env):null;
 if(!local&&!candidate)return die(404);
 const origin=local?fixtureOrigin:CLOUD_ORIGIN;
 const registry:Record<string,string>=local?{[fixtureClient]:fixtureRedirect}:{[candidate!.clientId]:candidate!.callback};
 const cookie=request.headers.get("cookie")?.split(";").map(x=>x.trim()).find(x=>x.startsWith(cookieName+"="))?.slice(cookieName.length+1);
 if(request.method!=="POST"||request.headers.get("origin")!==origin||!request.headers.get("content-type")?.startsWith("application/json"))return die(403);
 if(u.pathname.endsWith("/pending")){
  let raw;try{raw=(await request.json() as {oauthQuery?:string}).oauthQuery;}catch{return die(400);}
  if(typeof raw!=="string"||raw.length>8192)return die(400);
  const params=new URLSearchParams(raw),signedKeys=new Set(["sig","ba_param",...params.getAll("ba_param")]);
  const signedQuery=new URLSearchParams([...params].filter(([key])=>signedKeys.has(key))).toString();
  const {secret}=await auth.$context;
  if(!await verifyOAuthQueryParams(signedQuery,secret))return die(400);
  if(required.some(k=>!signedKeys.has(k)||params.getAll(k).length!==1))return die(400);
  const client=params.get("client_id")||"";if(!Object.prototype.hasOwnProperty.call(registry,client)||params.get("redirect_uri")!==registry[client]||params.get("response_type")!=="code"||
      params.get("scope")!=="openid profile"||params.get("code_challenge_method")!=="S256"||
      !/^[A-Za-z0-9_-]{43}$/.test(params.get("code_challenge")||"")||
      !/^[A-Za-z0-9_-]{20,100}$/.test(params.get("nonce")||"")||!/^[A-Za-z0-9_-]{20,100}$/.test(params.get("state")||""))return die(400);
  // Store exact validated immutable demo authorize inputs, never a user URL.
  const redirect=new URL(fixedPath,origin);for(const k of required)redirect.searchParams.set(k,params.get(k)!);
  const token=Array.from(crypto.getRandomValues(new Uint8Array(32)),x=>x.toString(16).padStart(2,"0")).join("");
  await env.DB.prepare("DELETE FROM cloud_identity_pending WHERE expires_at<=?").bind(Date.now()).run();
  if(cookie&&/^[a-f0-9]{64}$/.test(cookie))await env.DB.prepare("DELETE FROM cloud_identity_pending WHERE token_hash=?").bind(await digest(cookie)).run();
  const inserted=await env.DB.prepare("INSERT INTO cloud_identity_pending(token_hash,authorize_url,expires_at) SELECT ?,?,? WHERE (SELECT COUNT(*) FROM cloud_identity_pending)<1000 RETURNING token_hash").bind(await digest(token),redirect.toString(),Date.now()+120000).first();if(!inserted)return die(429);
  // This HTTPS-only fixture cookie is host-scoped, expiring, HttpOnly and Secure.
  return Response.json({ready:true},{headers:{"cache-control":"no-store","set-cookie":cookieName+"="+token+"; Path=/api/identity/cloud; Secure; HttpOnly; SameSite=Strict; Max-Age=120"}});
 }
 if(u.pathname.endsWith("/resume")){
  const session=await auth.api.getSession({headers:request.headers,query:{disableCookieCache:true}});
  if(!session?.user?.id)return die(401);
  if(!cookie||!/^[a-f0-9]{64}$/.test(cookie))return die(400);
  const pendingDigest=await digest(cookie);
  const row=await env.DB.prepare("DELETE FROM cloud_identity_pending WHERE token_hash=? AND expires_at>? RETURNING authorize_url").bind(pendingDigest,Date.now()).first();
  if(!row)return die(400);
  const next=new URL(String(row.authorize_url));if(next.origin!==origin||next.pathname!==fixedPath)return die(400);
  return Response.json({resume:next.pathname+next.search},{headers:{"cache-control":"no-store","set-cookie":cookieName+"=; Path=/api/identity/cloud; Secure; HttpOnly; SameSite=Strict; Max-Age=0"}});
 }
 return die(404);
}
