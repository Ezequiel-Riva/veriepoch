import { readFile, writeFile } from 'node:fs/promises';
import { makeReceipt, verifyReceipt } from './core.mjs';
const [command, ...args] = process.argv.slice(2);
try {
  if(command==='sign' && args.length===4) {
    const [path,out,agent_id,action]=args;
    const artifact=await readFile(path);
    const receipt=await makeReceipt({agent_id,action,artifact});
    await writeFile(out,JSON.stringify(receipt,null,2)+'\n',{flag:'wx'});
    console.log('Created self-signed hybrid receipt; no identity or external timestamp attested.');
  } else if(command==='verify'&&(args.length===1||args.length===2)) {
    const [path,artifactPath]=args;
    const raw=await readFile(path,'utf8'); if(raw.length>65536) throw Error('Receipt exceeds 64 KiB');
    const result=await verifyReceipt(JSON.parse(raw),artifactPath?await readFile(artifactPath):null);
    console.log(JSON.stringify(result,null,2)); if(!result.verdict.startsWith('hybrid_'))process.exitCode=1;
  } else {console.error('Usage: node src/cli.mjs sign <artifact> <receipt.json> <agent-id> <action>\n       node src/cli.mjs verify <receipt.json> [artifact]');process.exitCode=2;}
} catch(e){console.error(e.message);process.exitCode=1;}
