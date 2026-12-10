import {writeFile} from 'node:fs/promises';import {pack} from '../site/vim-web.mjs';
await writeFile(process.argv[2],await pack([{name:'vietnam.txt',bytes:new TextEncoder().encode('Tôi yêu tiếng Việt. '.repeat(5000))},{name:'binary.bin',bytes:Uint8Array.of(0,255,42)}]));
