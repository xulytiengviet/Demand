import {packAgent} from '../site/vim-agent.mjs';
import {writeFile} from 'node:fs/promises';
await writeFile(process.argv[2],await packAgent([{name:'a.cvss',bytes:new TextEncoder().encode('toiy iwy tizb vidf.')},{name:'scene.svg',bytes:new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"><text>hello</text></svg>')}]));
