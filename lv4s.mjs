import converter from './vendor/cvnss/converter.cjs';
import {search} from './vendor/kifa/search.mjs';
import {Worker} from 'node:worker_threads';
function parallelPass(layers){return Promise.all([false,true].map(back=>new Promise((resolve,reject)=>{const w=new Worker(new URL('./pass-worker.mjs',import.meta.url),{workerData:{layers,back}});w.once('message',resolve);w.once('error',reject);w.once('exit',c=>{if(c!==0)reject(Error('worker exit '+c));});})));}
function core(converter, search, parallelPass) {
 const BOS="<s>", EOS="</s>", N=-Infinity, key=(...a)=>JSON.stringify(a), get=(m,k)=>m.get(k)||0, inc=(m,k)=>m.set(k,get(m,k)+1);
 const bare=s=>s.normalize("NFD").replace(/\p{M}/gu,"").replace(/đ/gi,"d").toLowerCase();
 const tone=s=>s.normalize("NFD").replace(/[\u0300\u0301\u0303\u0309\u0323]/g,"").normalize("NFC").toLowerCase();
 const word=/^[\p{L}\p{M}]+$/u, alphabet="abcdefghijklmnopqrstuvwxyz ";
 function toTrit(s){return [...s].flatMap(c=>{let d=alphabet.indexOf(c);if(d<0)throw Error("not Base27");return [Math.floor(d/9)-1,Math.floor(d/3)%3-1,d%3-1];});}
 function fromTrit(a){if(a.length%3||a.some(x=>![-1,0,1].includes(x)))throw Error("bad trits");let s="";for(let i=0;i<a.length;i+=3)s+=alphabet[(a[i]+1)*9+(a[i+1]+1)*3+a[i+2]+1];return s;}
 function deletes(s){return new Set([s,...[...s].map((_,i)=>[...s].filter((_,j)=>j!==i).join(""))]);}
 function edit1(a,b){if(a===b)return 0;if(Math.abs(a.length-b.length)>1)return 2;if(a.length===b.length){const d=[];for(let i=0;i<a.length;i++)if(a[i]!==b[i])d.push(i);return d.length===1||d.length===2&&d[1]===d[0]+1&&a[d[0]]===b[d[1]]&&a[d[1]]===b[d[0]]?1:2;}if(a.length>b.length)[a,b]=[b,a];let i=0;while(i<a.length&&a[i]===b[i])i++;return a.slice(i)===b.slice(i+1)?1:2;}
 function train(lines,lexicon=[],phrases=[]){
  const m={uni:new Map(),bi:new Map(),out:new Map(),incoming:new Map(),doc:new Map(),co:new Map(),dict:new Map(),tone:new Map(),del:new Map(),phrases:new Set(),V:0};
  const put=(map,k,v)=>{if(!map.has(k))map.set(k,new Set());map.get(k).add(v);};
  for(const line of lines){const ws=line.normalize("NFC").toLowerCase().match(/[\p{L}\p{M}]+/gu)||[];if(!ws.length)continue;const seq=[BOS,...ws,EOS];for(const w of seq)inc(m.uni,w);for(let i=1;i<seq.length;i++){inc(m.bi,key(seq[i-1],seq[i]));inc(m.out,seq[i-1]);inc(m.incoming,seq[i]);}const obs=new Set(ws.map(bare));for(const w of new Set(ws)){inc(m.doc,w);for(const x of obs)if(x!==bare(w))inc(m.co,key(w,x));}}
  for(const raw of [...m.uni.keys(),...lexicon]){const w=raw.normalize("NFC").toLowerCase();if(!word.test(w)||w.length>64)continue;const b=bare(w);put(m.dict,b,w);put(m.tone,tone(w),w);}
  for(const b of m.dict.keys())if(/^[a-z]+$/.test(b)&&b.length<=24)for(const d of deletes(b))put(m.del,d,b);
  for(const p of phrases){const ws=p.normalize("NFC").toLowerCase().trim().split(/\s+/);if(ws.length>=2&&ws.length<=5&&ws.every(w=>word.test(w)))m.phrases.add(key(...ws));}m.V=m.uni.size+2;return m;
 }
 function candidates(raw,m,mode,protectedTerms){
  const x=raw.normalize("NFC"),l=x.toLowerCase(),b=bare(x),rows=new Map();
  const add=(w,penalty,mask,kind)=>{const old=rows.get(w);if(!old||penalty<old.penalty)rows.set(w,{word:w,penalty,mask,kind});};
  const display=w=>x!==l&&x[0]===x[0].toUpperCase()?w[0].toUpperCase()+w.slice(1):w;
  if(protectedTerms.includes(raw)||/^[A-Z]{2,}$/.test(raw)||!word.test(raw)||raw.length>64){add(raw,0,0,"literal");}
  else if(mode==="cvss"||mode==="cvn"){
   const q=converter.inspectWord(x,mode);
   if(q.sources.length)for(const w of new Set([q.selected,...q.candidates]))if(converter.fromCqn(w)[mode]===x)add(w,0,1,"oracle");
   if(!rows.size)add(raw,0,0,"oov");
  }else if(mode==="plain"&&!/^[a-z]+$/i.test(x)){add(raw,0,0,"literal");}
  else{
   const exact=mode==="tone"?m.tone.get(tone(x)):m.dict.get(b);
   for(const w of exact||[]){const p=(mode==="correct"&&x!==b&&l!==w)?0.4:0;add(display(w),p,1,"lexicon");}
   if(mode==="correct"&&/^[a-z]+$/.test(b)&&b.length>=3&&b.length<=24){
    const keys=new Set();for(const d of deletes(b))for(const v of m.del.get(d)||[])if(edit1(b,v)===1)keys.add(v);
    for(const v of keys)for(const w of m.dict.get(v)||[])add(display(w),2.8,1,"edit1");
   }
   if(!rows.size||mode==="correct"&&!rows.has(x))add(raw,rows.size?5:0,0,"oov");
  }
  const all=[...rows.values()].sort((a,b)=>a.penalty-b.penalty||a.word.localeCompare(b.word,"vi"));
  if(all.length>128)throw Error("candidate budget exceeded; narrow lexicon or input");
  return {raw,choices:all.map(c=>c.word),cells:all.map(c=>{const code=converter.fromCqn(c.word).cvss.toLowerCase();return {...c,code,trits:c.mask===1&&/^[a-z ]+$/.test(code)?toTrit(code):null};})};
 }
 const logadd=(a,b)=>a===N?b:b===N?a:Math.max(a,b)+Math.log1p(Math.exp(-Math.abs(a-b)));
 function pass(layers,back=false){const a=Array.from({length:layers.length+1},()=>new Map());a[back?layers.length:0].set(back?EOS:BOS,0);for(let j=0;j<layers.length;j++){const i=back?layers.length-1-j:j,src=a[back?i+1:i],dst=a[back?i:i+1];for(const e of layers[i]){const u=back?e.w:e.p,v=back?e.p:e.w;if(src.has(u))dst.set(v,logadd(dst.get(v)??N,src.get(u)-e.cost));}}return a;}
 function scan(layers){const f=[new Set([BOS])],b=Array(layers.length+1);b[layers.length]=new Set([EOS]);for(const es of layers)f.push(new Set(es.filter(e=>f.at(-1).has(e.p)).map(e=>e.w)));for(let i=layers.length-1;i>=0;i--)b[i]=new Set(layers[i].filter(e=>b[i+1].has(e.w)).map(e=>e.p));return {connected:f.at(-1).has(EOS),layers:layers.map((es,i)=>es.filter(e=>f[i].has(e.p)&&b[i+1].has(e.w)))};}
 function graph(layers){const rows=layers.map(es=>{const m=new Map();for(const e of es){if(!m.has(e.p))m.set(e.p,[]);m.get(e.p).push({state:e.w,label:e.w,cost:e.cost});}return m;});const h=Array(layers.length+1).fill(0);for(let i=layers.length-1;i>=0;i--)h[i]=h[i+1]+layers[i].reduce((a,e)=>Math.min(a,e.cost),Infinity);return {start:BOS,length:layers.length,edges:(i,p)=>rows[i].get(p)||[],suffixLowerBounds:()=>h};}
 function topK(layers,K){let prev=new Map([[BOS,[{cost:0,path:[]}]]]);for(const es of layers){const next=new Map();for(const e of es)for(const r of prev.get(e.p)||[]){if(!next.has(e.w))next.set(e.w,[]);next.get(e.w).push({cost:r.cost+e.cost,path:[...r.path,e.w]});}for(const r of next.values()){r.sort((a,b)=>a.cost-b.cost);r.splice(K);}prev=next;}return prev.get(EOS)||[];}
 function oracle(layers,method){const ids=new Map(),id=(i,w)=>{const k=key(i,w);if(!ids.has(k))ids.set(k,ids.size);return ids.get(k);};const s=id(0,BOS),t=id(layers.length,EOS),es=layers.flatMap((a,i)=>a.map(e=>[id(i,e.p),id(i+1,e.w),e.cost])),n=ids.size;
  if(method==="bellman-ford"){if(n*es.length>5e6)throw Error("Bellman-Ford audit budget");const d=Array(n).fill(Infinity);d[s]=0;for(let i=1;i<n;i++){let changed=false;for(const [u,v,c] of es)if(d[u]+c<d[v]){d[v]=d[u]+c;changed=true;}if(!changed)break;}return d[t];}
  if(method==="floyd-warshall"){if(n>192)throw Error("Floyd-Warshall audit budget");const d=Array.from({length:n},(_,i)=>Array.from({length:n},(_,j)=>i===j?0:Infinity));for(const [u,v,c] of es)d[u][v]=Math.min(d[u][v],c);for(let k=0;k<n;k++)for(let i=0;i<n;i++)if(Number.isFinite(d[i][k]))for(let j=0;j<n;j++)d[i][j]=Math.min(d[i][j],d[i][k]+d[k][j]);return d[s][t];}throw Error("unknown oracle");
 }
 function segment(path,m){const n=path.length,d=Array(n+1).fill(Infinity),b=Array(n+1).fill(1);d[0]=0;for(let i=1;i<=n;i++)for(let l=1;l<=Math.min(5,i);l++){if(l>1&&!m.phrases.has(key(...path.slice(i-l,i).map(x=>x.toLowerCase()))))continue;if(d[i-l]+1<d[i]){d[i]=d[i-l]+1;b[i]=l;}}const words=[];for(let i=n;i>0;i-=b[i])words.unshift(path.slice(i-b[i],i).join(" "));return {cost:d[n],words};}
 async function decode(text,m,{mode="correct",K=12,parallel=false,threshold=null,method="viterbi",protectedTerms=[],segWeight=.1,contextRanker=null,audit=false}={}){
  if(typeof text!=="string"||text.length>8192||!text.isWellFormed()||!["plain","tone","correct","cvss","cvn"].includes(mode)||!Number.isInteger(K)||K<1||K>64||!(threshold===null||Number.isFinite(threshold))||!Number.isFinite(segWeight)||segWeight<0||!["viterbi","dijkstra","astar"].includes(method))throw Error("invalid input/config");
  const matches=[...text.matchAll(/https?:\/\/[^\s]+|[\p{L}\p{M}\p{N}._%+-]+@[\p{L}\p{N}.-]+\.[\p{L}]+|[\p{L}\p{M}]+/gu)];if(matches.length>128)throw Error("slot budget");
  const slots=matches.map(x=>candidates(x[0],m,mode,protectedTerms)), obs=slots.map(s=>{const a=new Set(s.cells.filter(c=>c.kind!=="edit1").map(c=>bare(c.word)));return a.size===1?[...a][0]:null;});let budget=0;
  const full=Array.from({length:slots.length+1},(_,i)=>{const left=i?slots[i-1].cells:[{word:BOS,mask:0}],right=i<slots.length?slots[i].cells:[{word:EOS,penalty:0,mask:0}];budget+=left.length*right.length;if(budget>20000)throw Error("edge budget");
   const norm=w=>w===BOS||w===EOS?w:w.toLowerCase(),total=right.reduce((s,c)=>s+get(m.uni,norm(c.word))+1,0);
   const others=[...new Set(obs.filter((x,j)=>x!==null&&Math.abs(j-i)>1))];
   return left.flatMap(a=>right.map(c=>{const u=norm(a.word),v=norm(c.word),count=get(m.bi,key(u,v)),f=Math.log((count+1)/(get(m.out,u)+m.V)),b=Math.log((count+1)/(get(m.incoming,v)+m.V)),lex=v===EOS?0:-Math.log((get(m.uni,v)+1)/total),xs=others.filter(x=>x!==bare(v)),ctx=v===EOS||!xs.length?0:xs.reduce((s,x)=>s-Math.log((get(m.co,key(v,x))+1)/(get(m.doc,v)+2)),0)/xs.length;
    return {p:a.word,w:c.word,cost:-(f+b)/2+.25*lex+.6*ctx+.4*(count?0:1)+c.penalty,logBigram:f,mask:c.mask};
   }));});
  let g=scan(threshold===null?full:full.map(a=>a.filter(e=>e.logBigram>=threshold))),pruneFallback=!g.connected;if(pruneFallback)g=scan(full);if(!g.connected)throw Error("no path");const layers=g.layers;
  // Ternary reachability scan: -1 cannot belong to any BOS-EOS path,
  // 0 is a reachable literal/OOV, +1 is a reachable lexicon/oracle cell.
  const tritScan=slots.map((s,i)=>{const live=new Set(layers[i].map(e=>e.w));return s.cells.map(c=>live.has(c.word)?c.mask:-1);});
  const [F,B]=parallel?await parallelPass(layers):[pass(layers),pass(layers,true)];const logZ=F.at(-1).get(EOS),logZBackward=B[0].get(BOS);if(!Number.isFinite(logZ)||Math.abs(logZ-logZBackward)>1e-8)throw Error("partition mismatch");
  const posterior=slots.map((s,i)=>s.choices.map(w=>({word:w,p:Math.exp((F[i+1].get(w)??N)+(B[i+1].get(w)??N)-logZ)})));
  const best=search(graph(layers),method),paths=topK(layers,K).map(r=>{const path=r.path.slice(0,-1),seg=segment(path,m);return {path,baseCost:r.cost,segmented:seg.words,score:r.cost+segWeight*seg.cost};});
  if(contextRanker){const c=await contextRanker(paths.map(r=>r.path));if(!Array.isArray(c)||c.length!==paths.length||c.some(x=>!Number.isFinite(x)))throw Error("bad context scores");paths.forEach((r,i)=>{r.score+=c[i];r.contextCost=c[i];});}paths.sort((a,b)=>a.score-b.score);
  const render=path=>{let pos=0,s="";for(let i=0;i<matches.length;i++){s+=text.slice(pos,matches[i].index)+path[i];pos=matches[i].index+matches[i][0].length;}return s+text.slice(pos);};
  const audits=audit?Object.fromEntries(["viterbi","dijkstra","astar","bellman-ford","floyd-warshall"].map(a=>[a,["bellman-ford","floyd-warshall"].includes(a)?oracle(layers,a):search(graph(layers),a).cost])):null;
  return {text:render(paths[0].path),paths:paths.map(r=>({...r,text:render(r.path)})),posterior,slots,tritScan,logZ,logZBackward,baseBestCost:best.cost,pruneFallback,edges:layers.flat().length,fullEdges:budget,audits,unknown:slots.filter(s=>s.cells.every(c=>c.mask===0&&c.kind==="oov")).map(s=>s.raw),optimality:"exact base Top-K on retained lattice; contextual and segmentation rerank only within K"};
 }
 return {train,decode,pass,graph,topK,oracle,scan,segment,toTrit,fromTrit,edit1,bare,tone};
}
export {converter};
export const {train,decode,pass,graph,topK,oracle,scan,segment,toTrit,fromTrit,edit1,bare,tone}=core(converter,search,parallelPass);
