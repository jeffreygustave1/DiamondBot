import assert from "node:assert/strict";
import {randomBytes} from "node:crypto";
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
 const env={DB:wrap(sqlite),APP_ORIGIN:origin,BETTER_AUTH_SECRET:randomBytes(48).toString("hex")};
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
 const day=new Date().toISOString().slice(0,10),count=sqlite.prepare("SELECT COUNT(*) AS n FROM identity_profile_photo_write WHERE day=?").get(day).n;
 const insert=sqlite.prepare("INSERT INTO identity_profile_photo_write VALUES(?,?,?,?)");
 for(let i=count;i<100;i++)insert.run("synthetic-global-"+i,"synthetic-owner-"+i,day,Date.now()-40000);
 sqlite.prepare("UPDATE identity_profile_photo_write SET created_ms=created_ms-31000 WHERE user_id=?").run(b.user.id);
 assert.equal((await upload(b.cookie,jpg)).status,429);
 assert.deepEqual(new Uint8Array(await (await get(b.cookie)).arrayBuffer()),other);
 assert.deepEqual(sqlite.prepare("PRAGMA foreign_key_check").all(),[]);
 console.log("PASS actual signed Better Auth Worker session, disposable SQLite full migration chain; owner-only BLOB, limits, no public reads and session revocation");
}finally{sqlite?.close();await rm(dir,{recursive:true,force:true});}
