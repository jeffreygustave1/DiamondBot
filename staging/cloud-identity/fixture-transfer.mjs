// SYNTHETIC rehearsal only. No live filesystem paths, no export/import commands.
// A future operator-reviewed production tool must validate authorization and
// custody independently. Do not run against actual data.
import {createCipheriv,createDecipheriv,randomBytes} from "node:crypto";
const tag=Buffer.from("diamond-identity-fixture-v1");
const userColumns=["id","name","email","emailVerified","image","createdAt","updatedAt","username","displayUsername"];
const accountColumns=["id","accountId","providerId","userId","password","createdAt","updatedAt"];
export function sealSyntheticCredentialSnapshot(db,key,{fixtureOnly=false}={}){
 if(!fixtureOnly||key.length!==32)throw Error("Synthetic fixture only");
 const users=db.prepare("SELECT "+userColumns.join(",")+" FROM user WHERE EXISTS (SELECT 1 FROM account WHERE account.userId=user.id AND providerId='credential' AND password IS NOT NULL)").all();
 const accounts=db.prepare("SELECT "+accountColumns.join(",")+" FROM account WHERE providerId='credential' AND password IS NOT NULL").all();
 if(users.some(x=>!x.id||!x.username)||accounts.some(x=>!x.password||!users.some(u=>u.id===x.userId)))throw Error("Invalid password-backed identity snapshot");
 const nonce=randomBytes(12),cipher=createCipheriv("aes-256-gcm",key,nonce);cipher.setAAD(tag);
 const ciphertext=Buffer.concat([cipher.update(JSON.stringify({format:"fixture-v1",users,accounts})),cipher.final()]);
 return Buffer.concat([nonce,cipher.getAuthTag(),ciphertext]);
}
export function restoreSyntheticCredentialSnapshot(db,sealed,key,{fixtureOnly=false}={}){
 if(!fixtureOnly||key.length!==32||sealed.length<29)throw Error("Synthetic fixture only");
 const decipher=createDecipheriv("aes-256-gcm",key,sealed.subarray(0,12));decipher.setAAD(tag);decipher.setAuthTag(sealed.subarray(12,28));
 const payload=JSON.parse(Buffer.concat([decipher.update(sealed.subarray(28)),decipher.final()]).toString());
 if(payload.format!=="fixture-v1"||!Array.isArray(payload.users)||!Array.isArray(payload.accounts))throw Error("Invalid fixture snapshot");
 if(db.prepare("SELECT COUNT(*) AS n FROM user").get().n!==0||db.prepare("SELECT COUNT(*) AS n FROM account").get().n!==0)throw Error("Destination must be empty");
 const insert=(table,columns)=>db.prepare("INSERT INTO "+table+"("+columns.join(",")+") VALUES("+columns.map(()=>"?").join(",")+")");
 db.exec("BEGIN");try{
  const users=insert("user",userColumns),accounts=insert("account",accountColumns);
  for(const u of payload.users)users.run(...userColumns.map(k=>u[k]));
  for(const a of payload.accounts){if(a.providerId!=="credential"||typeof a.password!=="string")throw Error("Unapproved account provider");accounts.run(...accountColumns.map(k=>a[k]));}
  db.exec("COMMIT");
 }catch(e){db.exec("ROLLBACK");throw e;}
 return {users:payload.users.length,credentialAccounts:payload.accounts.length};
}
