import { keccak_256 } from '@noble/hashes/sha3';
import { sha256 } from '@noble/hashes/sha256';
const hex=b=>Buffer.from(b).toString('hex');
// Independent JCS: ECMAScript JSON.stringify for strings/ints; UTF-16 key order (JS default sort).
const jcs=v=>v===null||typeof v!=='object'?JSON.stringify(v):Array.isArray(v)?'['+v.map(jcs).join(',')+']':'{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+jcs(v[k])).join(',')+'}';
const payload=Buffer.from('QLAYER golden fixture payload\n');
const env={protocol:'qlp-001',version:1,domain:{chainId:46630,proofRegistry:null,audience:'qlayer-proof-v1'},
 subject:{type:'key',id:'0x'+'ab'.repeat(32)},action:'document.signed',
 payload:{hashAlgorithm:'sha-256',hash:'0x'+hex(sha256(payload)),mediaType:'text/plain; charset=utf-8',byteLength:payload.length},
 key:{id:'0x'+'ab'.repeat(32),version:1,provider:'cellframe-dap',algorithm:'cellframe-dap/dilithium-mode1/sha3-256/dap-sign-v1'},
 nonce:'AAECAwQFBgcICQoLDA0ODw',issuedAt:'2026-12-04T00:00:00Z',expiresAt:null,signature:'c2lnbmF0dXJlLXBsYWNlaG9sZGVy'};
const {signature,...uns}=env;
const input=Buffer.concat([Buffer.from('QLAYER:QLP-001:SIGNED\n'),Buffer.from(jcs(uns))]);
console.log(JSON.stringify({envelope:env,payloadHash:env.payload.hash,signingInputSha256:'0x'+hex(sha256(input)),signingInputJcs:jcs(uns),commitment:'0x'+hex(keccak_256(Buffer.from(jcs(env))))},null,1));
