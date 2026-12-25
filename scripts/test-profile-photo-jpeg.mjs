import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {validateProfileJPEG,normalizeProfileJPEG} from "../worker/src/identity-profile-photo.mjs";
const seg=(marker,body)=>[255,marker,(body.length+2)>>8,(body.length+2)&255,...body];
// Valid baseline grayscale JPEG of a constant 8x8 block. No member data.
// Independent browser canvas fixture tested separately; this is a tiny syntax fixture.
export function fixture(width=8,height=8,gray=0){
 const dc=[0,1,...Array(15).fill(0),gray?1:0],ac=[16,1,...Array(15).fill(0),0];
 const blocks=Math.ceil(width/8)*Math.ceil(height/8),bits=[];
 for(let i=0;i<blocks;i++){bits.push(0);if(gray)bits.push(1);bits.push(0);}
 while(bits.length%8)bits.push(1);
 const entropy=[];
 for(let i=0;i<bits.length;i+=8){const b=bits.slice(i,i+8).reduce((a,v)=>a*2+v,0);entropy.push(b);if(b===255)entropy.push(0);}
 return Uint8Array.from([255,216,...seg(224,[74,70,73,70,0,1,1,0,0,1,0,1,0,0]),...seg(219,[0,...Array(64).fill(1)]),...seg(192,[8,height>>8,height&255,width>>8,width&255,1,1,17,0]),...seg(196,[...dc,...ac]),...seg(218,[1,1,0,0,63,0]),...entropy,255,217]);
}
test("strict baseline: valid 8x8 and 512x512, rejects too-large declared dimensions",()=>{
 for(const [w,h] of [[8,8],[1,1],[512,512],[9,17]])assert.deepEqual(validateProfileJPEG(fixture(w,h)),{width:w,height:h});
 assert.equal(validateProfileJPEG(fixture(513,8)),null);
});
test("rejects EXIF/comment/ICC metadata; noncanonical JFIF thumb; progressive, trailing data and invalid entropy",()=>{
 const jpg=fixture(), insert=(marker,body)=>Uint8Array.from([255,216,...seg(marker,body),...jpg.slice(2)]);
 for(const marker of [225,226,254,227])assert.equal(validateProfileJPEG(insert(marker,[1,2,3])),null);
 const thumb=jpg.slice();thumb[18]=1;assert.equal(validateProfileJPEG(thumb),null);
 const prog=jpg.slice();const sof=prog.findIndex((v,i)=>v===255&&prog[i+1]===192);prog[sof+1]=194;assert.equal(validateProfileJPEG(prog),null);
 assert.equal(validateProfileJPEG(Uint8Array.from([...jpg,60,115,99,114,105,112,116,62])),null);
 assert.equal(validateProfileJPEG(jpg.slice(0,-1)),null);
 const entropy=jpg.slice();entropy[entropy.length-3]=0;assert.equal(validateProfileJPEG(entropy),null);
 assert.equal(validateProfileJPEG(new Uint8Array(131073)),null);
 for(let i=0;i<jpg.length;i++)assert.equal(validateProfileJPEG(jpg.slice(0,i)),null);
});

test("real synthetic Chromium canvas JPEG loses ICC entirely and remains strictly valid",()=>{
 const original=new Uint8Array(readFileSync(new URL("fixtures/profile-photo-canvas.jpg",import.meta.url)));
 assert.equal(validateProfileJPEG(original),null); // raw includes standard ICC metadata
 const normalized=normalizeProfileJPEG(original);
 assert.ok(normalized);assert.deepEqual({width:normalized.width,height:normalized.height},{width:512,height:512});
 assert.ok(normalized.bytes.length<original.length);
 assert.deepEqual(validateProfileJPEG(normalized.bytes),{width:512,height:512});
 assert.ok(!Buffer.from(normalized.bytes).includes(Buffer.from("ICC_PROFILE")));
 const bad=original.slice();const app2=bad.findIndex((v,i)=>v===255&&bad[i+1]===226);bad[app2+4+13]=2;
 assert.equal(normalizeProfileJPEG(bad),null);
 const exif=Uint8Array.from([255,216,...seg(225,[1,2,3]),...original.slice(2)]);
 assert.equal(normalizeProfileJPEG(exif),null);
});
