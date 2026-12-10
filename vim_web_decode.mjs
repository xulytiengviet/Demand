import {readFile} from 'node:fs/promises';import {open,MAX_ARCHIVE} from './site/vim-web.mjs';
const f=await import('node:fs/promises');const handle=await f.open(process.argv[2],'r');let data;try{const s=await handle.stat();if(s.size>MAX_ARCHIVE)throw Error('archive limit');data=await handle.readFile();if(data.length>MAX_ARCHIVE)throw Error('archive limit')}finally{await handle.close()}
const v=await open(new Uint8Array(data));const docs=[];for(const d of v.list())docs.push([d.name,Buffer.from(await v.read(d.name)).toString('base64')]);process.stdout.write(JSON.stringify(docs));
