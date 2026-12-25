import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {readdirSync,readFileSync} from 'node:fs';
import {handleManagedDevices} from '../worker/src/identity-managed-devices.mjs';
const db=new DatabaseSync(':memory:');db.exec('PRAGMA foreign_keys=ON');
const migrations=new URL('../worker/migrations/',import.meta.url);
for(const f of readdirSync(migrations).filter(x=>x.endsWith('.sql')).sort())db.exec(readFileSync(new URL(f,migrations),'utf8'));
const now=Date.now(),stamp=new Date(now-120000).toISOString(),expires=new Date(now+3600000).toISOString();
for(const id of ['a','b']){db.prepare('INSERT INTO user(id,name,email,emailVerified,createdAt,updatedAt) VALUES(?,?,?,?,?,?)').run(id,id,id+'@fixture.invalid',1,stamp,stamp);}
for(const [id,owner,agent] of [['desktop','a','Mozilla/5.0 (Windows NT 10.0) Chrome/123.0 Edg/123.0'],['old','a',null],['other','b',null]]){
 db.prepare('INSERT INTO session(id,userId,token,createdAt,updatedAt,expiresAt,userAgent) VALUES(?,?,?,?,?,?,?)').run(id,owner,id+'-synthetic-token',stamp,stamp,expires,agent);
 db.prepare('INSERT INTO identity_trusted_session VALUES(?,?,?)').run(id,owner,now-120000);
}
for(const id of ['a','b'])db.prepare('INSERT INTO identity_signin_policy VALUES(?,?,0)').run(id,now-120000);
const wrap={prepare(sql){const st=db.prepare(sql);return {bind(...args){return{first:()=>st.get(...args),all:()=>({results:st.all(...args)}),run:()=>({meta:{changes:Number(st.run(...args).changes)}})}}}}};
const secret=randomBytes(32).toString('hex'),origin='https://fixture.invalid';
async function call(uid,sid,body,ua='Mozilla/5.0 (iPhone; CPU iPhone OS 18_4 like Mac OS X) Version/18.4 Mobile Safari/604.1'){
 const r=await handleManagedDevices(new Request(origin+'/api/identity/account/devices'+(body?'/rename':''),{method:body?'POST':'GET',headers:{origin,'user-agent':ua,...(body?{'content-type':'application/json'}:{})},...(body?{body:JSON.stringify(body)}:{})}),{origin,db:wrap,getSession:async()=>({user:{id:uid},session:{id:sid,userId:uid}}),nativeVerified:async()=>false,enabled:true,secret,now:()=>now});return {status:r.status,data:await r.json()};
}
let a=(await call('a','old')).data;assert.equal(a.devices.find(x=>x.current).label,'iPhone · Safari');assert.equal(a.devices.find(x=>!x.current).label,'Windows computer · Edge');
const old=a.devices.find(x=>x.current).id;
assert.equal((await call('a','old',{label:"Jeffrey's iPhone 13 Pro Max"})).status,200);
assert.equal((await call('a','desktop')).data.devices.find(x=>!x.current).label,"Jeffrey's iPhone 13 Pro Max");
assert.equal((await call('b','other',{deviceId:old,label:'Not the owner'})).status,400);
assert.equal((await call('a','old',{label:'<script>'})).status,400);
assert.equal((await call('a','desktop',{deviceId:old,label:'My phone'})).status,200);
assert.equal((await call('a','old')).data.devices.find(x=>x.current).label,'My phone');
db.prepare('DELETE FROM session WHERE id=?').run('old');
assert.equal((await call('a','old')).status,401);assert.equal(db.prepare('SELECT COUNT(*) AS n FROM identity_device_name').get().n,0);
assert.equal((await call('b','other')).status,200);
console.log('PASS real migration + managed device names, owner-bound handle, current UA recovery, desktop/mobile labels, revoke and cascade');
