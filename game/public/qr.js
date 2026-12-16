/* Minimal QR Code generator (byte mode, error correction level M, versions 1-10) -> SVG string.
   Follows ISO/IEC 18004; structure after Project Nayuki's reference implementation (MIT). */
(function(){
const ECC_M_CW=[0,10,16,26,18,24,16,18,22,22,26];          /* EC codewords per block, level M */
const BLOCKS_M=[0,1,1,1,2,2,4,4,4,5,5];                   /* number of blocks, level M */
const ALIGN=[[],[],[6,18],[6,22],[6,26],[6,30],[6,34],[6,22,38],[6,24,42],[6,26,46],[6,28,50]];
function rawModules(v){let r=(16*v+128)*v+64;if(v>=2){const n=Math.floor(v/7)+2;r-=(25*n-10)*n-55;if(v>=7)r-=36}return r}
const dataCw=v=>Math.floor(rawModules(v)/8)-ECC_M_CW[v]*BLOCKS_M[v];
/* Reed-Solomon over GF(256), poly 0x11D */
function mul(x,y){let z=0;for(let i=7;i>=0;i--){z=(z<<1)^((z>>>7)*0x11D);z^=((y>>>i)&1)*x}return z&255}
function divisor(d){const r=new Array(d).fill(0);r[d-1]=1;let root=1;for(let i=0;i<d;i++){for(let j=0;j<r.length;j++){r[j]=mul(r[j],root);if(j+1<r.length)r[j]^=r[j+1]}root=mul(root,2)}return r}
function remainder(data,div){const r=div.map(()=>0);for(const b of data){const f=b^r.shift();r.push(0);div.forEach((c,i)=>r[i]^=mul(c,f))}return r}
function encode(text){
 const bytes=Array.from(new TextEncoder().encode(text));let v=1;
 const cc=v=>v<10?8:16;for(;v<=10;v++){if(4+cc(v)+bytes.length*8<=dataCw(v)*8)break}if(v>10)throw new Error('QR: text too long');
 const bits=[];const put=(val,n)=>{for(let i=n-1;i>=0;i--)bits.push((val>>>i)&1)};
 put(4,4);put(bytes.length,cc(v));bytes.forEach(b=>put(b,8));
 const cap=dataCw(v)*8;put(0,Math.min(4,cap-bits.length));while(bits.length%8)bits.push(0);
 for(let p=0xEC;bits.length<cap;p^=0xEC^0x11)put(p,8);
 const data=[];for(let i=0;i<bits.length;i+=8)data.push(bits.slice(i,i+8).reduce((a,b)=>a<<1|b,0));
 /* split into blocks, add EC, interleave */
 const nb=BLOCKS_M[v],ecl=ECC_M_CW[v],raw=Math.floor(rawModules(v)/8),nShort=nb-raw%nb,shortLen=Math.floor(raw/nb);
 const div=divisor(ecl),blocks=[];let k=0;
 for(let i=0;i<nb;i++){const dl=shortLen-ecl+(i<nShort?0:1);const dat=data.slice(k,k+dl);k+=dl;const ec=remainder(dat,div);if(i<nShort)dat.push(0);blocks.push(dat.concat(ec))}
 const out=[];for(let i=0;i<blocks[0].length;i++)blocks.forEach((b,j)=>{if(i!==shortLen-ecl||j>=nShort)out.push(b[i])});
 /* matrix */
 const n=v*4+17,M=[...Array(n)].map(()=>Array(n).fill(false)),F=[...Array(n)].map(()=>Array(n).fill(false));
 const set=(x,y,d)=>{M[y][x]=d;F[y][x]=true};
 for(let i=0;i<n;i++){set(6,i,i%2===0);set(i,6,i%2===0)}
 const finder=(x,y)=>{for(let dy=-4;dy<=4;dy++)for(let dx=-4;dx<=4;dx++){const d=Math.max(Math.abs(dx),Math.abs(dy)),xx=x+dx,yy=y+dy;if(xx>=0&&xx<n&&yy>=0&&yy<n)set(xx,yy,d!==2&&d!==4)}};
 finder(3,3);finder(n-4,3);finder(3,n-4);
 const al=ALIGN[v];al.forEach((a,i)=>al.forEach((b,j)=>{if(i===0&&j===0||i===0&&j===al.length-1||i===al.length-1&&j===0)return;for(let dy=-2;dy<=2;dy++)for(let dx=-2;dx<=2;dx++)set(a+dx,b+dy,Math.max(Math.abs(dx),Math.abs(dy))!==1)}));
 const fmt=mask=>{const d=(0<<3)|mask;let r=d;for(let i=0;i<10;i++)r=(r<<1)^((r>>>9)*0x537);const b=((d<<10)|r)^0x5412;
  const g=i=>((b>>>i)&1)===1;for(let i=0;i<=5;i++)set(8,i,g(i));set(8,7,g(6));set(8,8,g(7));set(7,8,g(8));for(let i=9;i<15;i++)set(14-i,8,g(i));
  for(let i=0;i<8;i++)set(n-1-i,8,g(i));for(let i=8;i<15;i++)set(8,n-15+i,g(i));set(8,n-8,true)};
 fmt(0);
 if(v>=7){let r=v;for(let i=0;i<12;i++)r=(r<<1)^((r>>>11)*0x1F25);const b=(v<<12)|r;for(let i=0;i<18;i++){const bit=((b>>>i)&1)===1,a=n-11+i%3,c=Math.floor(i/3);set(a,c,bit);set(c,a,bit)}}
 /* place data (zigzag) */
 let i=0;for(let right=n-1;right>=1;right-=2){if(right===6)right=5;for(let vert=0;vert<n;vert++)for(let j=0;j<2;j++){const x=right-j,up=((right+1)&2)===0,y=up?n-1-vert:vert;
  if(!F[y][x]&&i<out.length*8){M[y][x]=((out[i>>>3]>>>(7-(i&7)))&1)===1;i++}}}
 const masks=[(x,y)=>(x+y)%2===0,(x,y)=>y%2===0,(x,y)=>x%3===0,(x,y)=>(x+y)%3===0,(x,y)=>(Math.floor(x/3)+Math.floor(y/2))%2===0,(x,y)=>x*y%2+x*y%3===0,(x,y)=>(x*y%2+x*y%3)%2===0,(x,y)=>((x+y)%2+x*y%3)%2===0];
 const apply=m=>{for(let y=0;y<n;y++)for(let x=0;x<n;x++)if(!F[y][x]&&masks[m](x,y))M[y][x]=!M[y][x]};
 const penalty=()=>{let p=0;
  for(let y=0;y<n;y++){let run=1;for(let x=1;x<=n;x++){if(x<n&&M[y][x]===M[y][x-1])run++;else{if(run>=5)p+=run-2;run=1}}}
  for(let x=0;x<n;x++){let run=1;for(let y=1;y<=n;y++){if(y<n&&M[y][x]===M[y-1][x])run++;else{if(run>=5)p+=run-2;run=1}}}
  for(let y=0;y<n-1;y++)for(let x=0;x<n-1;x++){const c=M[y][x];if(c===M[y][x+1]&&c===M[y+1][x]&&c===M[y+1][x+1])p+=3}
  const pat=[true,false,true,true,true,false,true];const has=(get,a)=>{for(let s=0;s+7<=n;s++){let m=true;for(let t=0;t<7;t++)if(get(a,s+t)!==pat[t]){m=false;break}if(!m)continue;
   const L=s-4>=0?[...Array(4)].every((_,q)=>!get(a,s-1-q)):s===0||[...Array(s)].every((_,q)=>!get(a,q));const R=s+11<=n?[...Array(4)].every((_,q)=>!get(a,s+7+q)):[...Array(n-s-7)].every((_,q)=>!get(a,s+7+q));if(L||R)p+=40}};
  for(let a=0;a<n;a++){has((r,c)=>M[r][c],a);has((c,r)=>M[r][c],a)}
  let dark=0;M.forEach(r=>r.forEach(c=>{if(c)dark++}));const tot=n*n;p+=10*(Math.ceil(Math.abs(dark*20-tot*10)/tot)-1);return p};
 let best=0,bp=Infinity;for(let m=0;m<8;m++){apply(m);fmt(m);const p=penalty();if(p<bp){bp=p;best=m}apply(m)}
 apply(best);fmt(best);return M}
function svg(text,px){const M=encode(text),n=M.length,q=4,s=n+q*2;let d='';M.forEach((r,y)=>r.forEach((c,x)=>{if(c)d+='M'+(x+q)+' '+(y+q)+'h1v1h-1z'}));
 return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 '+s+' '+s+'" width="'+(px||200)+'" height="'+(px||200)+'" shape-rendering="crispEdges" role="img" aria-label="QR"><rect width="100%" height="100%" fill="#fff"/><path d="'+d+'" fill="#000"/></svg>'}
window.QR={encode,svg};
})();
