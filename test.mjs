import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {train,decode,converter,pass,graph,topK,oracle,scan,toTrit,fromTrit,edit1} from './lv4s.mjs';
import {search} from './vendor/kifa/search.mjs';
import {corpus,phrases} from './corpus.mjs';
let checks=0;const ok=(x,m)=>{assert.ok(x,m);checks++};const close=(a,b)=>Math.abs(a-b)<1e-8;
for(const [p,sha] of [['./vendor/cvnss/converter.cjs','1d9d336bf19d8aa59807761cf02f99f35718748e'],['./vendor/kifa/search.mjs','b4011f2dde8f8214f5b5a980280ff702d57a16c2']]){const b=readFileSync(new URL(p,import.meta.url));ok(createHash('sha1').update('blob '+b.length+'\0').update(b).digest('hex')===sha,p);}
ok(converter.selfTest().ok,'CVNSS oracle');ok(fromTrit(toTrit('abcdefghijklmnopqrstuvwxyz '))==='abcdefghijklmnopqrstuvwxyz ','trits');ok(edit1('teing','tieng')===1,'transpose');ok(edit1('tien','tieng')===1,'insert');ok(edit1('abc','xyz')===2,'edit reject');
let seed=20261208;const rand=()=>((seed=(1664525*seed+1013904223)>>>0)/2**32);const words=['a','b','c'];
for(let t=0;t<200;t++){
 const ls=Array.from({length:6},(_,i)=>(i?words:['<s>']).flatMap(p=>(i===5?['</s>']:words).map(w=>({p,w,cost:Math.floor(rand()*20)/2}))));
 const all=[];function walk(i,p,c,path){if(i===ls.length){all.push({cost:c,path});return;}for(const e of ls[i])if(e.p===p)walk(i+1,e.w,c+e.cost,[...path,e.w]);}walk(0,'<s>',0,[]);all.sort((a,b)=>a.cost-b.cost);
 for(const method of ['viterbi','dijkstra','astar'])ok(close(search(graph(ls),method).cost,all[0].cost),method);
 for(const method of ['bellman-ford','floyd-warshall'])ok(close(oracle(ls,method),all[0].cost),method);
 const best=topK(ls,12);ok(best.length===12&&best.every((r,i)=>close(r.cost,all[i].cost)),'Top-K');const F=pass(ls),B=pass(ls,true),z=all.reduce((s,r)=>s+Math.exp(-r.cost),0);ok(close(F.at(-1).get('</s>'),Math.log(z))&&close(B[0].get('<s>'),Math.log(z)),'partition');
 for(let i=0;i<5;i++)for(const w of words)ok(close(Math.exp(F[i+1].get(w)+B[i+1].get(w)-Math.log(z)),all.filter(r=>r.path[i]===w).reduce((s,r)=>s+Math.exp(-r.cost),0)/z),'marginal');
}
const model=train(corpus,[],phrases);
const demos=[['toi dang hoc tieng viet','correct','tôi đang học tiếng việt'],['toi dang hoc teing viet','correct','tôi đang học tiếng việt'],['tôi đang hộc tiếng việt','correct','tôi đang học tiếng việt'],['me mua ca o cho','plain','mẹ mua cá ở chợ'],['bac si kham benh','plain','bác sĩ khám bệnh'],['hom nay troi dep','correct','hôm nay trời đẹp'],['ban hoc bang go','plain','bàn học bằng gỗ'],['toi dang viet bai','correct','tôi đang viết bài'],['toiy dagp hocr tizb vidf','cvss','tôi đang học tiếng việt'],['XYZ, 123!','correct','XYZ, 123!'],['','correct',''],['https://example.com/a','correct','https://example.com/a']];
for(const [x,mode,y] of demos){const a=await decode(x,model,{mode,audit:true}),b=await decode(x,model,{mode,parallel:true});ok(a.text===y,x+' -> '+a.text);ok(a.text===b.text&&JSON.stringify(a.posterior)===JSON.stringify(b.posterior),'worker equality');ok(Object.values(a.audits).every(v=>close(v,a.baseBestCost)),'five solvers');ok(a.posterior.every(row=>close(row.reduce((s,c)=>s+c.p,0),1)),'normalized');ok(a.tritScan.every(row=>row.every(v=>[-1,0,1].includes(v))),'trit scan');}
for(const code of ['ed','es','od','of','os']){const r=await decode(code,model,{mode:'cvss'});ok(r.slots[0].choices.length===2,'collision');ok(r.slots[0].choices.every(w=>converter.fromCqn(w).cvss===code),'roundtrip');}
const cvn=converter.fromCqn('tôi đang học tiếng việt').cvn;ok((await decode(cvn,model,{mode:'cvn'})).text==='tôi đang học tiếng việt','CVN');
ok((await decode('toi dang hoc',model,{threshold:0})).pruneFallback,'prune fallback');
ok((await decode('tôi đang hộc tiếng việt',model,{mode:'plain'})).text==='tôi đang hộc tiếng việt','plain preserves accents');
const sparse=[[{p:'<s>',w:'a',cost:0},{p:'<s>',w:'b',cost:0}],[{p:'a',w:'</s>',cost:0}]];ok(scan(sparse).layers[0].length===1,'dead node');ok(!scan([[]]).connected,'disconnected');
console.log(JSON.stringify({checks,randomGraphs:200,exhaustivePaths:48600,demos:demos.length,converter:converter.selfTest(),status:'PASS'},null,2));
