import assert from "node:assert/strict";
import {randomBytes,createHash} from "node:crypto";
import {PROFILE_CLIENT,PROFILE_SCOPE} from "../worker/src/identity-profile-photo-scoped.mjs";
import {mkdtemp,readFile,writeFile,readdir,rm,symlink,mkdir} from "node:fs/promises";
import {tmpdir} from "node:os";
import {join,resolve} from "node:path";
import {execFileSync} from "node:child_process";
import {DatabaseSync} from "node:sqlite";
import {fixture} from "./test-profile-photo-jpeg.mjs";
const root=resolve(new URL("..",import.meta.url).pathname),dir=await mkdtemp(join(tmpdir(),"diamond-profile-photo-"));
const origin="https://diamondcloud.fixture.invalid",password=randomBytes(24).toString("hex");
let sqlite;
function wrap(native){
 const stmt=(sql,values=[])=>{const s=native.prepare(sql);return {bind(...a){return stmt(sql,a)},first(){return s.get(...values)??null},all(){return {results:s.all(...values)}},run(){return {meta:{changes:Number(s.run(...values).changes)}}}};};
 return {native,prepare:stmt,batch(stmts){native.exec("BEGIN IMMEDIATE");try{const r=stmts.map(s=>s.run());native.exec("COMMIT");return r}catch(e){native.exec("ROLLBACK");throw e}}};
}
try{
 await symlink(join(root,"node_modules"),join(dir,"node_modules"),"dir");await mkdir(join(dir,"src"));
 for(const file of await readdir(join(root,"worker/src")))await writeFile(join(dir,"src",file),await readFile(join(root,"worker/src",file)));
 const entry=join(dir,"src/index.ts"),source=await readFile(entry,"utf8");
 // Real Better Auth uses SQLite adapter in disposable integration, not a fake session.
 await writeFile(entry,source.replace("database: env.DB,","database: env.DB.native,"));
 const bundle=join(dir,"worker.mjs");
 execFileSync(join(root,"node_modules/.bin/esbuild"),[entry,"--bundle","--platform=node","--format=esm","--packages=external","--outfile="+bundle],{stdio:"ignore"});
 const {default:worker}=await import(bundle);
 sqlite=new DatabaseSync(join(dir,"identity.sqlite"));sqlite.exec("PRAGMA foreign_keys=ON");
 for(const file of (await readdir(join(root,"worker/migrations"))).filter(x=>x.endsWith(".sql")).sort())sqlite.exec(await readFile(join(root,"worker/migrations",file),"utf8"));
 const staged=sqlite.prepare("SELECT id,disabled FROM oauthClient WHERE id IN (?,?,?) ORDER BY id").all("diamondlounge-secure-first-party","diamondsite-community-first-party","diamondsite-profile-photo");
 assert.equal(staged.length,3);assert.ok(staged.every(x=>x.disabled===1),"all new production registrations must be staged disabled");
 // Activate only the disposable isolated fixture to test actual OAuth consent.
 sqlite.prepare("UPDATE oauthClient SET disabled=0 WHERE id=? AND disabled=1").run("diamondsite-profile-photo");

 const env={DB:wrap(sqlite),APP_ORIGIN:origin,BETTER_AUTH_SECRET:randomBytes(48).toString("hex"),DIAMOND_SITE_PROFILE_SCOPE_ENABLED:"1"};
 const call=async(path,{cookie="",method="GET",body,headers={}}={})=>worker.fetch(new Request(origin+path,{method,headers:{origin,cookie,...headers},...(body===undefined?{}:{body})}),env);
 async function signup(name){
  const r=await call("/api/auth/sign-up/email",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({name,username:name,email:name+"@example.invalid",password})});
  assert.equal(r.status,200);const user=(await r.json()).user,cookie=r.headers.getSetCookie().map(v=>v.split(";")[0]).join("; ");
  assert.ok(cookie.includes("better-auth"));return {user,cookie};
 }
 const a=await signup("fixture-alice"),b=await signup("fixture-bob"),path="/api/identity/profile-photo";
 const get=(cookie)=>call(path,{cookie});
 const upload=(cookie,bytes,headers={})=>call(path,{cookie,method:"POST",body:bytes,headers:{"content-type":"image/jpeg",...headers}});
 const jpg=fixture(16,16),other=fixture(9,12);
 assert.equal((await get("")).status,401);
 assert.equal((await upload("",jpg)).status,401);
 assert.equal((await get(a.cookie.replace(/(better-auth\.session_token=)[^;]+/,"$1forged"))).status,401);
 assert.equal((await get(a.cookie)).status,404);
 assert.equal((await upload(a.cookie,jpg,{origin:"https://other.invalid"})).status,403);
 assert.equal((await upload(a.cookie,jpg,{"content-type":"image/png"})).status,415);
 assert.equal((await upload(a.cookie,new Uint8Array(131073))).status,413);
 assert.equal((await upload(a.cookie,new Uint8Array([...jpg,1]))).status,415);
 const first=await upload(a.cookie,jpg);assert.equal(first.status,200);assert.deepEqual(await first.json(),{ok:true});
 const fetched=await get(a.cookie);assert.equal(fetched.status,200);assert.equal(fetched.headers.get("content-type"),"image/jpeg");assert.match(fetched.headers.get("cache-control"),/no-store/);assert.equal(fetched.headers.get("cross-origin-resource-policy"),"same-origin");assert.deepEqual(new Uint8Array(await fetched.arrayBuffer()),jpg);
 assert.equal((await get(b.cookie)).status,404);
 assert.equal((await get("")).status,401);
 assert.equal((await call(path+"?userId="+a.user.id,{cookie:b.cookie})).status,400);
 assert.equal((await upload(b.cookie,other)).status,200);
 assert.deepEqual(new Uint8Array(await (await get(b.cookie)).arrayBuffer()),other);
 assert.deepEqual(new Uint8Array(await (await get(a.cookie)).arrayBuffer()),jpg);
 assert.equal((await upload(a.cookie,other)).status,429);
 sqlite.prepare("UPDATE identity_profile_photo_write SET created_ms=created_ms-31000 WHERE user_id=?").run(a.user.id);
 assert.equal((await upload(a.cookie,other)).status,200);
 assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM identity_profile_photo WHERE user_id=?").get(a.user.id).n,1);
 assert.deepEqual(new Uint8Array(await (await get(a.cookie)).arrayBuffer()),other);
 // Fill remaining quota and ensure one further attempt cannot mutate existing BLOB.
 for(let i=0;i<3;i++){sqlite.prepare("UPDATE identity_profile_photo_write SET created_ms=created_ms-31000 WHERE user_id=?").run(a.user.id);assert.equal((await upload(a.cookie,other)).status,200);}
 sqlite.prepare("UPDATE identity_profile_photo_write SET created_ms=created_ms-31000 WHERE user_id=?").run(a.user.id);
 assert.equal((await upload(a.cookie,jpg)).status,429);
 assert.deepEqual(new Uint8Array(await (await get(a.cookie)).arrayBuffer()),other);
 // Revoking the signed session defeats even the stale signed session cookie.
 sqlite.prepare("DELETE FROM session WHERE userId=?").run(a.user.id);
 assert.equal((await get(a.cookie)).status,401);assert.equal((await upload(a.cookie,jpg)).status,401);
 assert.equal(sqlite.prepare("SELECT COUNT(*) AS n FROM identity_profile_photo").get().n,2);
 const scoped=await signup("fixture-scoped");
 sqlite.prepare("UPDATE user SET emailVerified=1 WHERE id=?").run(scoped.user.id);
 async function grant(client,redirect,scope){
   const verifier=randomBytes(32).toString("base64url"),state=randomBytes(18).toString("base64url"),nonce=randomBytes(18).toString("base64url");
   const params=new URLSearchParams({response_type:"code",client_id:client,redirect_uri:redirect,scope,state,nonce,code_challenge:createHash("sha256").update(verifier).digest("base64url"),code_challenge_method:"S256"});
   const auth=await call("/api/auth/oauth2/authorize?"+params,{cookie:scoped.cookie,headers:{accept:"application/json"}});
   const consent=new URL(auth.headers.get("location")||(await auth.json()).url,origin);assert.equal(consent.pathname,"/consent");
   const keys=new Set(["sig","ba_param",...consent.searchParams.getAll("ba_param")]);
   const query=new URLSearchParams([...consent.searchParams].filter(([key])=>keys.has(key))).toString();
   const decision=await call("/api/auth/oauth2/consent",{cookie:scoped.cookie,method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({accept:true,oauth_query:query})});
   assert.equal(decision.status,200);const callback=new URL((await decision.json()).url);assert.equal(callback.searchParams.get("state"),state);
   const token=await worker.fetch(new Request(origin+"/api/auth/oauth2/token",{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded"},body:new URLSearchParams({grant_type:"authorization_code",client_id:client,redirect_uri:redirect,code:callback.searchParams.get("code"),code_verifier:verifier})}),env);
   assert.equal(token.status,200);return token.json();
 }
 const dedicated=await grant(PROFILE_CLIENT,"https://diamondsite.pages.dev/api/profile-photo/callback?diamond_auth_callback=1","openid profile "+PROFILE_SCOPE);
 const ordinary=await grant("xmc1CgdM5IByyuwAOFKOLPmvH6eBiyhc","https://diamondsite.pages.dev/?diamond_auth_callback=1","openid profile");
 assert.match(dedicated.access_token,/^[A-Za-z]{32}$/);assert.ok(dedicated.scope.split(" ").includes(PROFILE_SCOPE));
 const use=(token,method="GET",body,extra={})=>worker.fetch(new Request(origin+"/api/identity/scoped-profile-photo",{method,headers:{origin:"https://diamondsite.pages.dev",...(token?{authorization:"Bearer "+token}:{}),...(body?{"content-type":"image/jpeg"}:{}),...extra},...(body?{body}:{})}),env);
 assert.equal((await use(null)).status,401);assert.equal((await use(ordinary.access_token,"POST",jpg)).status,401);
 assert.equal((await use(dedicated.access_token,"POST",jpg,{origin:"https://evil.invalid"})).status,403);
 assert.equal((await use(dedicated.access_token)).status,404);
 const wrote=await use(dedicated.access_token,"POST",jpg);assert.equal(wrote.status,200);assert.equal(wrote.headers.get("x-diamond-sub"),scoped.user.id);
 assert.deepEqual(new Uint8Array(await (await get(scoped.cookie)).arrayBuffer()),jpg);
 const retrieved=await use(dedicated.access_token);assert.equal(retrieved.status,200);assert.equal(retrieved.headers.get("x-diamond-sub"),scoped.user.id);assert.deepEqual(new Uint8Array(await retrieved.arrayBuffer()),jpg);
 sqlite.prepare("UPDATE oauthAccessToken SET revoked=datetime('now') WHERE userId=? AND clientId=?").run(scoped.user.id,PROFILE_CLIENT);
 assert.equal((await use(dedicated.access_token)).status,401);assert.equal((await use(dedicated.access_token,"POST",other)).status,401);
 console.log("PASS real dedicated OAuth PKCE consent, scoped owner save and Cloud canonical read, normal OAuth denied and revoked scope denied");
 const day=new Date().toISOString().slice(0,10),count=sqlite.prepare("SELECT COUNT(*) AS n FROM identity_profile_photo_write WHERE day=?").get(day).n;
 const insert=sqlite.prepare("INSERT INTO identity_profile_photo_write VALUES(?,?,?,?)");
 for(let i=count;i<100;i++)insert.run("synthetic-global-"+i,"synthetic-owner-"+i,day,Date.now()-40000);
 sqlite.prepare("UPDATE identity_profile_photo_write SET created_ms=created_ms-31000 WHERE user_id=?").run(b.user.id);
 assert.equal((await upload(b.cookie,jpg)).status,429);
 assert.deepEqual(new Uint8Array(await (await get(b.cookie)).arrayBuffer()),other);
 assert.deepEqual(sqlite.prepare("PRAGMA foreign_key_check").all(),[]);
 console.log("PASS actual signed Better Auth Worker session, disposable SQLite full migration chain; owner-only BLOB, limits, no public reads and session revocation");
}finally{sqlite?.close();await rm(dir,{recursive:true,force:true});}
