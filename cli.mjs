import {readFileSync} from 'node:fs';
import {train,decode} from './lv4s.mjs';
import {corpus,phrases} from './corpus.mjs';
const [mode='correct',source='--demo',...args]=process.argv.slice(2);
const m=train(source==='--demo'?corpus:readFileSync(source,'utf8').split(/\r?\n/),[],phrases);
console.log(JSON.stringify(await decode(args.join(' ')||'toi dang hoc teing viet',m,{mode}),null,2));
