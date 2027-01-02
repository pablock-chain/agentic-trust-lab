import {readFileSync} from 'node:fs';
import {createHash,createPublicKey,verify} from 'node:crypto';
import assert from 'node:assert/strict';
const c=JSON.parse(readFileSync(process.argv[2],'utf8'));
const bytes=s=>Buffer.from(s,'utf8');
const K=b=>createHash('keccak-256').update(b).digest();
const hex=b=>'0x'+b.toString('hex');
const pref=(n,...parts)=>Buffer.concat([Buffer.of(n),...parts]);
const hash=/^0x[0-9a-f]{64}$/;
const token=/^[a-z0-9-]{1,64}$/;
const id=(r,n)=>/^eip155:[1-9][0-9]*:0x[0-9a-f]{40}$/.test(r)&&/^(0|[1-9][0-9]*)$/.test(n)&&BigInt(n)<(1n<<256n);
const stamp=s=>typeof s==='string'&&/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(s)&&Number.isFinite(Date.parse(s))&&new Date(s).toISOString()===s.slice(0,-1)+'.000Z'&&!s.startsWith('0000');
const sig=r=>Buffer.from(r.signature,'base64');
const authentic=(name,r)=>{
  const key=createPublicKey({key:Buffer.from(c.publicKeys[name],'base64'),format:'der',type:'spki'});
  return key.asymmetricKeyType==='ml-dsa-65'&&sig(r).length===3309&&verify(null,bytes(r.message),key,sig(r));
};
const commitment=r=>hex(K(pref(4,K(bytes(r.message)),K(sig(r)))));
function merkle(entries){
  let level=entries.map(e=>K(pref(0,bytes(e))));
  if(!level.length)return hex(K(Buffer.of(2)));
  while(level.length>1){
    const next=[];
    for(let i=0;i<level.length;i+=2)next.push(i+1===level.length?level[i]:K(pref(1,level[i],level[i+1])));
    level=next;
  }
  return hex(level[0]);
}
function logMessage(l){
  return `{"v":1,"standard":"pq-agent-log","agentRegistry":${JSON.stringify(l.agentRegistry)},"agentId":${l.agentId},"day":${JSON.stringify(l.day)},"entries":${l.entries.length},"root":"${merkle(l.entries)}"}`;
}
function parseEntry(e,day){
  const [when,kind,execution,issuer,auth,outcome,ref,tail,...extra]=e.split('|');
  if(extra.length||tail!==''||kind!=='a2a-execution-v1'||!stamp(when)||when.slice(0,10)!==day||!token.test(execution)||!token.test(issuer)||![auth,outcome,ref].every(x=>hash.test(x)))return null;
  return {when,execution,issuer,auth,outcome,ref};
}
function parseReceipt(r){
  const a=r.message.split('|');
  if(a.length!==9||a[0]!=='agentic-trust-lab/receipt/v1'||!id(a[1],a[2])||!a.slice(3,6).every(x=>token.test(x))||!a.slice(6,8).every(x=>hash.test(x))||!stamp(a[8]))return null;
  return {registry:a[1],agent:a[2],issuer:a[3],key:a[4],execution:a[5],auth:a[6],outcome:a[7],when:a[8]};
}
function evaluate(case_){
  const l=c.logs[case_.log], result={log:'invalid',entries:[],duplicateExecutionIds:[],uncitedEntries:null,actualExecution:'unknown'};
  const key=c.logKeys[l.agentRegistry+'|'+l.agentId];
  if(!id(l.agentRegistry,l.agentId)||!key||logMessage(l)!==l.message||!authentic(key,l))return result;
  result.log='verified'; result.uncitedEntries=l.entries.filter(e=>e.endsWith('|')).length;
  const seen=new Set(), duplicates=new Set(), evidence=case_.receipts.map(n=>c.receipts[n]);
  for(const entry of l.entries){
    const e=parseEntry(entry,l.day);
    let status='malformed_entry',binding='unknown';
    if(e){
      if(seen.has(e.execution))duplicates.add(e.execution);
      seen.add(e.execution);
      const envelope=evidence.find(r=>commitment(r)===e.ref);
      if(!envelope)status=evidence.length?'commitment_mismatch':'missing';
      else{
        const r=parseReceipt(envelope);
        if(!r)status='malformed_receipt';
        else{
          const epoch=c.receiptKeys[r.issuer]?.[r.key], t=case_.checkpoints[e.ref];
          if(!epoch)status='key_unknown';
          else if(!authentic(epoch.publicKey,envelope))status='signature_invalid';
          else if(!stamp(t))status='authority_unknown';
          else if(!(epoch.from<=t&&t<epoch.until))status='key_inactive_at_observation';
          else if(r.issuer!==e.issuer)status='issuer_not_expected';
          else{
            status='authenticated';binding=String(r.registry===l.agentRegistry&&r.agent===l.agentId&&r.execution===e.execution&&r.auth===e.auth&&r.outcome===e.outcome&&r.when===e.when);
          }
        }
      }
    }
    result.entries.push([binding,status]);
  }
  result.duplicateExecutionIds=[...duplicates].sort(); return result;
}
assert.equal(hex(K(Buffer.alloc(0))),'0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');
for(const case_ of c.cases){
  const actual=evaluate(case_);
  assert.deepEqual(actual,case_.expected,case_.name);
  console.log(case_.name+': '+JSON.stringify(actual));
}
console.log(`${c.cases.length}/${c.cases.length} passed`);
