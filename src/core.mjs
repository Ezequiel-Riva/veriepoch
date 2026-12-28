/* VeriEpoch receipt protocol v0.1 — experimental, not a certification. */
const enc = new TextEncoder();
const SCHEMA = 'veriepoch.receipt/0.1';
const // Fixed ordering and field set, not general RFC 8785.
  bodyFields = ['schema','purpose','agent_id','action','issued_at','nonce','artifact_sha256','keys'];
const algorithms = [
  {field:'ed25519', name:'Ed25519', sigLength:64, keyLength:44},
  {field:'mldsa65', name:'ML-DSA-65', sigLength:3309, keyLength:1974}
];
const tuple = (o, fields) => o && typeof o === 'object' && !Array.isArray(o) &&
  Object.keys(o).length===fields.length && fields.every(k=>Object.hasOwn(o,k));
const b64 = bytes => btoa(Array.from(new Uint8Array(bytes), b=>String.fromCharCode(b)).join(''));
function unb64(s,size) {
  if(typeof s!=='string'||s.length!==4*Math.ceil(size/3)||!/^[A-Za-z0-9+/]+={0,2}$/.test(s)) throw Error('Invalid base64 length or alphabet');
  const a=Uint8Array.from(atob(s), c=>c.charCodeAt(0));
  if(a.length!==size||b64(a)!==s) throw Error('Non-canonical base64');
  return a;
}
function field(s, max, name){
  if(typeof s!=='string'||!s.length||s.length>max||/[\u0000-\u001f\u007f]/.test(s)||/[^\u0020-\u007E]/.test(s)) throw Error('Invalid '+name+' (printable ASCII only)');
  return s;
}
function canonicalBody(body){
  if(!tuple(body,bodyFields)||body.schema!==SCHEMA||body.purpose!=='agent-action-receipt') throw Error('Unrecognized receipt schema');
  if(!tuple(body.keys,['ed25519','mldsa65'])) throw Error('Both signer public keys are required');
  for(const a of algorithms) unb64(body.keys[a.field],a.keyLength);
  const time=body.issued_at;
  if(typeof time!=='string'||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(time)||!Number.isFinite(Date.parse(time))||new Date(time).toISOString()!==time) throw Error('Invalid UTC timestamp');
  if(typeof body.nonce!=='string'||!/^[0-9a-f]{32}$/.test(body.nonce)) throw Error('Invalid nonce');
  if(typeof body.artifact_sha256!=='string'||!/^[0-9a-f]{64}$/.test(body.artifact_sha256)) throw Error('Invalid SHA-256');
  return JSON.stringify({schema:SCHEMA,purpose:'agent-action-receipt',agent_id:field(body.agent_id,120,'agent_id'),action:field(body.action,240,'action'),issued_at:time,nonce:body.nonce,artifact_sha256:body.artifact_sha256,keys:{ed25519:body.keys.ed25519,mldsa65:body.keys.mldsa65}});
}
const message = body => enc.encode('VERIEPOCH-RECEIPT-V0.1\n'+canonicalBody(body));
const hex = b=>Array.from(new Uint8Array(b),v=>v.toString(16).padStart(2,'0')).join('');
async function sha256(bytes, c=globalThis.crypto){return hex(await c.subtle.digest('SHA-256',bytes));}
async function makeReceipt({agent_id,action,artifact},c=globalThis.crypto){
  if(!c?.subtle) throw Error('A secure context with Web Crypto is required');
  field(agent_id,120,'agent_id');field(action,240,'action');
  if(!(artifact instanceof Uint8Array)||artifact.length>10*1024*1024) throw Error('Artifact must be a byte array (maximum 10 MiB)');
  const keys={}, signing={};
  for(const a of algorithms){
    const p=await c.subtle.generateKey(a.name,false,['sign','verify']);
    keys[a.field]=b64(await c.subtle.exportKey('spki',p.publicKey)); signing[a.field]=p.privateKey;
  }
  const body={schema:SCHEMA,purpose:'agent-action-receipt',agent_id,action,issued_at:new Date().toISOString(),nonce:hex(c.getRandomValues(new Uint8Array(16))),artifact_sha256:await sha256(artifact,c),keys};
  const signatures={};
  for(const a of algorithms) signatures[a.field]=b64(await c.subtle.sign(a.name,signing[a.field],message(body)));
  return {body,signatures};
}
async function verifyReceipt(receipt,artifact,c=globalThis.crypto){
  if(!tuple(receipt,['body','signatures'])||!tuple(receipt.signatures,['ed25519','mldsa65'])) throw Error('Expected a v0.1 receipt with both signatures');
  const bytes=message(receipt.body);
  // Validate both signature representations before any algorithm is attempted.
  for(const a of algorithms) unb64(receipt.signatures[a.field],a.sigLength);
  if(artifact!=null&&(!(artifact instanceof Uint8Array)||artifact.length>10*1024*1024)) throw Error('Invalid artifact');
  const result={ed25519:'not_checked',mldsa65:'not_checked',artifact:'not_provided',identity:'unverified',timestamp:'self_asserted',anchor:'not_anchored'};
  for(const a of algorithms){
    try{
      const pub=await c.subtle.importKey('spki',unb64(receipt.body.keys[a.field],a.keyLength),a.name,false,['verify']);
      result[a.field]=(await c.subtle.verify(a.name,pub,unb64(receipt.signatures[a.field],a.sigLength),bytes))?'valid':'invalid';
    }catch(e){result[a.field]=e.name==='NotSupportedError'?'unsupported':'error';}
  }
  if(artifact!=null) result.artifact=(await sha256(artifact,c))===receipt.body.artifact_sha256?'match':'mismatch';
  result.verdict=([result.ed25519,result.mldsa65].some(v=>v==='invalid'||v==='error')||result.artifact==='mismatch')?'failed':
    (result.ed25519==='valid'&&result.mldsa65==='valid'?(artifact!=null?'hybrid_and_artifact_match':'hybrid_signatures_valid'):'incomplete');
  return result;
}
export {SCHEMA,sha256,makeReceipt,verifyReceipt,canonicalBody};
