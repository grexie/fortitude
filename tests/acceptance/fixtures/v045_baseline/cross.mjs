// Decode the same legitimate archive response and signed committee transitions Rust emitted.
import * as S from './src/libfortitude/dist/src/index.js';
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
const u=x=>Uint8Array.from(x), hex=x=>Buffer.from(x).toString("hex");
const steps=arr=>arr.map(([isRightSibling,b])=>({isRightSibling,siblingHash:u(b)}));
const x=JSON.parse(readFileSync('vectors/archive.json'));
const a=x.account;
const r=S.verifyCertifiedArchiveRangeTwoLevel(x.roster,x.chain,u(x.genesis),2,x.cert,{
 manifestBody:u(x.body),registryAddress:u(x.registry),registryAccountNonce:BigInt(a.nonce),
 registryAccountBalance:BigInt(a.balance),registryAccountCodeHash:u(a.code_hash),
 registryAccountStorageRoot:u(a.storage_root),manifestStorageKey:u(x.key),storageProof:steps(x.storage),accountProof:steps(x.acctProof),
 provider:u(x.provider),shardIndex:x.idx,sectorOffset:BigInt(x.offset),rangeOffset:x.start,rangeLength:x.size,requestedBytes:u(x.data),
 chunks:[{chunkIndex:x.chunk[0],chunkBytes:u(x.chunk[1]),steps:steps(x.chunk[2])}]
});
console.log('A11 Rust archive checked by TS',r,'range bytes',x.size);
assert(r.ok);assert.equal(r.manifestDigestHex,hex(x.digest));
const c=JSON.parse(readFileSync('vectors/committee.json'));
const pk=new Map(c.pks.map(([key,b])=>[hex(key),u(b)]));
function decode(v){
 const b=Buffer.from(v),epoch=b.readBigUInt64LE(0),denominator=b.readBigUInt64LE(8),n=b.readUInt32LE(16);
 assert.equal(b.length,20+n*40);
 const seats=Array.from({length:n},(_,i)=>{const pos=20+40*i,provider=u(b.subarray(pos,pos+32));return {provider,pubkey:pk.get(hex(provider)),weight:b.readBigUInt64LE(pos+32)}});
 assert.equal(seats.reduce((s,e)=>s+e.weight,0n),denominator);
 for(const e of seats){assert(e.pubkey);assert(10n*e.weight<=denominator)}
 const body=S.encodeFip109CommitteeBody(epoch,denominator,seats);
 assert.equal(hex(body),hex(b));
 return {body,seats,epoch,denominator,root:S.computeFip109CommitteeRoot(body)};
}
const s1=decode(c.e1),s2=decode(c.e2);
const client=new S.Fip109LightClient(s1), signatures=l=>l.map(([p,s])=>({provider:u(p),signature:u(s)}));
const next=l=>client.applyHandover({prevRoot:s1.root,nextCommittee:s2,boundaryHeight:BigInt(c.h),stateRoot:u(c.state),sigs:signatures(l)});
assert.equal(next(c.stalled).ok,false);assert(client.isStalled());
assert(next(c.handover).ok);
assert(client.verifyCheckpoint(u(c.laterDigest),signatures(c.later)));
assert.equal(client.verifyCheckpoint(u(c.laterDigest),signatures(c.short)),false);
console.log('A13 TS accepted Rust epochs',s1.epoch,s2.epoch,'bytes',s1.body.length,s2.body.length,'denominators',s1.denominator,s2.denominator,'handover stalled and resumed; later quorum results true and false');
// Independently supply the exact fixed Rust input values to the new SDK.
const fill=n=>new Uint8Array(32).fill(n);
const rec={chainId:4080n,genesisHash:fill(34),profile:fill(51),providerPubkey:new Uint8Array(1952).fill(17),regAnchor:fill(68),regBeacon:fill(85),minChallengeDelay:10n,proveWindow:50n};
const a42=S.deriveFip106Ids({...rec,sectorNumber:42n,regEpoch:7n,kind:0,assignmentId:fill(0),commD:fill(1),commC:fill(2),commR:fill(3),replacesPcId:fill(0),precommitHeight:100n});
const a44=S.deriveFip106Ids({...rec,sectorNumber:44n,regEpoch:9n,kind:1,assignmentId:fill(102),commD:fill(7),commC:fill(8),commR:fill(11),replacesPcId:a42.precommitId,precommitHeight:200n});
const fixed=S.selectCappedCommittee(1n,[5000,4000,1200,1200,1100,1100,1000,1000,900,900,800,800].map((w,i)=>({provider:fill(160+i),pubkey:new Uint8Array(0),weight:BigInt(w)})));
const rust=readFileSync('src/fortitude/tests/acceptance/src/v045_r10_tests.rs','utf8');
for(const [name,bytes] of Object.entries({ticket42:a42.ticket,pc42:a42.precommitId,ticket44:a44.ticket,pc44:a44.precommitId,committee:fixed.root})){
 assert(rust.includes(hex(bytes)));console.log('SDK digest matches Rust fixture',name,hex(bytes));
}
