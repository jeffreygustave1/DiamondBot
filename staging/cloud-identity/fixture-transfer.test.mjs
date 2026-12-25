import test from "node:test";import assert from "node:assert/strict";
import {DatabaseSync} from "node:sqlite";import {readFileSync} from "node:fs";import {randomBytes} from "node:crypto";
import {hashPassword,verifyPassword} from "better-auth/crypto";
import {sealSyntheticCredentialSnapshot,restoreSyntheticCredentialSnapshot} from "./fixture-transfer.mjs";
const base=new URL("../../",import.meta.url);
function fresh(){const db=new DatabaseSync(":memory:");for(const name of ["0001_initial.sql","0012_diamond_id.sql","0013_oauth_provider.sql"])db.exec(readFileSync(new URL("worker/migrations/"+name,base),"utf8"));return db;}
test("synthetic encrypted restore retains immutable subject and usable password hash, excludes external OAuth and session records",async()=>{
 const source=fresh(),dest=fresh(),pw=randomBytes(24).toString("hex"),hash=await hashPassword(pw),now=Date.now().toString();
 source.prepare("INSERT INTO user(id,name,email,emailVerified,createdAt,updatedAt,username,displayUsername) VALUES(?,?,?,?,?,?,?,?)").run("fixture-member-id","Fixture","fixture@example.invalid",0,now,now,"fixture","fixture");
 source.prepare("INSERT INTO account(id,accountId,providerId,userId,password,createdAt,updatedAt) VALUES(?,?,?,?,?,?,?)").run("fixture-credential-id","fixture-member-id","credential","fixture-member-id",hash,now,now);
 source.prepare("INSERT INTO account(id,accountId,providerId,userId,accessToken,createdAt,updatedAt) VALUES(?,?,?,?,?,?,?)").run("fixture-external","ext","google","fixture-member-id","synthetic-external-token",now,now);
 source.prepare("INSERT INTO session(id,expiresAt,token,createdAt,updatedAt,userId) VALUES(?,?,?,?,?,?)").run("fixture-session",now,"synthetic-session-token",now,now,"fixture-member-id");
 source.prepare("INSERT INTO jwks(id,publicKey,privateKey,createdAt) VALUES(?,?,?,?)").run("fixture-key","synthetic-public","synthetic-private",now);
 const key=randomBytes(32),sealed=sealSyntheticCredentialSnapshot(source,key,{fixtureOnly:true});assert.ok(!sealed.includes(Buffer.from(hash)));assert.throws(()=>restoreSyntheticCredentialSnapshot(dest,sealed,randomBytes(32),{fixtureOnly:true}));
 const result=restoreSyntheticCredentialSnapshot(dest,sealed,key,{fixtureOnly:true});assert.deepEqual(result,{users:1,credentialAccounts:1});
 const account=dest.prepare("SELECT * FROM account").get();assert.equal(account.userId,"fixture-member-id");assert.equal(account.id,"fixture-credential-id");assert.equal(account.password,hash);assert.ok(await verifyPassword({hash:account.password,password:pw}));assert.equal(account.accessToken,null);
 assert.equal(dest.prepare("SELECT id FROM user WHERE username='fixture'").get().id,"fixture-member-id");
 assert.equal(dest.prepare("SELECT COUNT(*) AS n FROM session").get().n,0);assert.equal(dest.prepare("SELECT COUNT(*) AS n FROM jwks").get().n,0);
 assert.throws(()=>restoreSyntheticCredentialSnapshot(dest,sealed,key,{fixtureOnly:true}));source.close();dest.close();
});
