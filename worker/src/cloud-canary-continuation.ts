// Isolated Cloud-origin canary only. No production route or real account.
import {verifyOAuthQueryParams} from "@better-auth/oauth-provider";
const origin="http://127.0.0.1:18791", clientId="cloud-canary-client-00000000000000001", redirectUri="https://cloud-rp.example.invalid/callback";
const fixedPath="/api/auth/oauth2/authorize", cookieName="cloud_fixture_pending";
const required=["response_type","client_id","redirect_uri","scope","state","nonce","code_challenge","code_challenge_method"];
const die=(status:number)=>Response.json({error:"CANARY_CONTINUATION_DENIED"},{status,headers:{"cache-control":"no-store"}});
const digest=async(value:string)=>Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(value))),x=>x.toString(16).padStart(2,"0")).join("");
export async function cloudCanaryContinuation(request:Request,env:any,auth:any):Promise<Response|null>{
 const u=new URL(request.url);if(!u.pathname.startsWith("/api/identity/canary/"))return null;
 if(env.CLOUD_IDENTITY_CONTINUATION_CANARY!=="local-fixture-only"||env.APP_ORIGIN!==origin||u.origin!==origin)return die(404);
 if(request.method!=="POST"||request.headers.get("origin")!==origin||!request.headers.get("content-type")?.startsWith("application/json"))return die(403);
 if(u.pathname.endsWith("/pending")){
  let raw;try{raw=(await request.json() as {oauthQuery?:string}).oauthQuery;}catch{return die(400);}
  if(typeof raw!=="string"||raw.length>8192)return die(400);
  const params=new URLSearchParams(raw),signedKeys=new Set(["sig","ba_param",...params.getAll("ba_param")]);
  const signedQuery=new URLSearchParams([...params].filter(([key])=>signedKeys.has(key))).toString();
  const {secret}=await auth.$context;
  if(!await verifyOAuthQueryParams(signedQuery,secret))return die(400);
  if(required.some(k=>!signedKeys.has(k)||params.getAll(k).length!==1))return die(400);
  if(params.get("client_id")!==clientId||params.get("redirect_uri")!==redirectUri||params.get("response_type")!=="code"||
      params.get("scope")!=="openid profile"||params.get("code_challenge_method")!=="S256"||
      !/^[A-Za-z0-9_-]{43}$/.test(params.get("code_challenge")||"")||
      !/^[A-Za-z0-9_-]{20,100}$/.test(params.get("nonce")||"")||!/^[A-Za-z0-9_-]{20,100}$/.test(params.get("state")||""))return die(400);
  // Store exact validated immutable demo authorize inputs, never a user URL.
  const redirect=new URL(fixedPath,origin);for(const k of required)redirect.searchParams.set(k,params.get(k)!);
  const token=Array.from(crypto.getRandomValues(new Uint8Array(32)),x=>x.toString(16).padStart(2,"0")).join("");
  await env.DB.prepare("DELETE FROM cloud_fixture_pending WHERE expires_at<=?").bind(Date.now()).run();
  await env.DB.prepare("INSERT INTO cloud_fixture_pending(token_hash,authorize_url,expires_at) VALUES(?,?,?)").bind(await digest(token),redirect.toString(),Date.now()+120000).run();
  // Secure is required on production HTTPS; this exact loopback-only fixture
  // deliberately uses HTTP and cannot be promoted as a production handler.
  return Response.json({ready:true},{headers:{"cache-control":"no-store","set-cookie":cookieName+"="+token+"; Path=/api/identity/canary; HttpOnly; SameSite=Strict; Max-Age=120"}});
 }
 if(u.pathname.endsWith("/resume")){
  const session=await auth.api.getSession({headers:request.headers,query:{disableCookieCache:true}});
  if(!session?.user?.id)return die(401);
  const cookie=request.headers.get("cookie")?.split(";").map(x=>x.trim()).find(x=>x.startsWith(cookieName+"="))?.slice(cookieName.length+1);
  if(!cookie||!/^[a-f0-9]{64}$/.test(cookie))return die(400);
  const row=await env.DB.prepare("DELETE FROM cloud_fixture_pending WHERE token_hash=? AND expires_at>? RETURNING authorize_url").bind(await digest(cookie),Date.now()).first();
  if(!row)return die(400);
  const next=new URL(String(row.authorize_url));if(next.origin!==origin||next.pathname!==fixedPath)return die(400);
  return Response.json({resume:next.pathname+next.search},{headers:{"cache-control":"no-store","set-cookie":cookieName+"=; Path=/api/identity/canary; HttpOnly; SameSite=Strict; Max-Age=0"}});
 }
 return die(404);
}
