"use strict";
const sharp=require("sharp"),fs=require("fs/promises"),path=require("path"),https=require("https");
const out=path.join(__dirname,"..","assets","heroes-original");
const leagues={
  1:["FIFA WORLD CUP","#274e78","#6ed1ff"],
  2:["CHAMPIONS LEAGUE","#17296b","#638dff"],
  3:["EUROPA LEAGUE","#663014","#ff9c36"],
  5:["UEFA NATIONS LEAGUE","#34405f","#a4b9ef"],
  9:["COPA AMERICA","#233e63","#62bfff"],
  11:["COPA SUDAMERICANA","#4b3b19","#e8c66c"],
  13:["COPA LIBERTADORES","#554326","#e6bf62"],
  39:["PREMIER LEAGUE","#482052","#c989ff"],
  61:["LIGUE 1","#25365c","#6b9fff"],
  78:["BUNDESLIGA","#631f2a","#ff5465"],
  88:["EREDIVISIE","#553719","#f7a94c"],
  94:["LIGA PORTUGAL","#234837","#74cba0"],
  135:["SERIE A","#173d81","#29baff"],
  136:["SERIE B","#173b62","#55c4ef"],
  137:["COPPA ITALIA","#244063","#5ebef7"],
  140:["LALIGA","#631d3b","#ff5266"],
  848:["CONFERENCE LEAGUE","#18483c","#63e1a1"]
};
// Reuse the photographic stadium source successfully used in the previous preview.
// Wikimedia Commons: Arena Corinthians 2.jpg; retain source reference for attribution.
const stadiumURL="https://thumb.wikimedia.org/wikipedia/commons/thumb/5/5c/Arena_Corinthians_2.jpg/1280px-Arena_Corinthians_2.jpg";
function download(url,redirects=0){
  return new Promise((resolve,reject)=>{
    if(redirects>3)return reject(new Error("redirect limit"));
    const req=https.get(url,{family:4,headers:{"User-Agent":"DadoLiveTV-Artwork/2.0 (static competition artwork)","Accept":"image/*"}},res=>{
      if([301,302,303,307,308].includes(res.statusCode)&&res.headers.location){res.resume();return download(new URL(res.headers.location,url).href,redirects+1).then(resolve,reject);}
      if(res.statusCode!==200){res.resume();return reject(new Error("HTTP "+res.statusCode+" "+url));}
      const chunks=[];let size=0;res.on("data",x=>{size+=x.length;if(size>12000000)req.destroy(new Error("asset too large"));else chunks.push(x);});
      res.on("end",()=>resolve(Buffer.concat(chunks)));res.on("error",reject);
    });req.setTimeout(15000,()=>req.destroy(new Error("timeout")));req.on("error",reject);
  });
}
async function retry(url){let error;for(let i=0;i<3;i++){try{return await download(url);}catch(e){error=e;}}throw error;}
const escape=s=>s.replace(/&/g,"&amp;").replace(/</g,"&lt;");
function art(id,logo,photo,lightLogo){
 const [name,base,accent]=leagues[id];
 const href="data:image/png;base64,"+logo.toString("base64");
 const bg="data:image/jpeg;base64,"+photo.toString("base64");
 const textSize=name.length>20?56:name.length>15?66:76;
 // The soft oval beneath dark wordmarks is deliberate: no destructive recoloring.
 const contrast=lightLogo?'':'<ellipse cx="1230" cy="450" rx="340" ry="320" fill="url(#softwhite)"/>';
 return Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="1920" height="1080" viewBox="0 0 1920 1080"><defs>'+
 '<linearGradient id="tint" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#02040c" stop-opacity=".96"/><stop offset=".48" stop-color="'+base+'" stop-opacity=".77"/><stop offset="1" stop-color="#02050d" stop-opacity=".89"/></linearGradient>'+
 '<linearGradient id="shade"><stop stop-color="#02050b" stop-opacity=".93"/><stop offset=".45" stop-color="#02050b" stop-opacity=".52"/><stop offset=".78" stop-color="#02050b" stop-opacity="0"/></linearGradient>'+
 '<radialGradient id="halo"><stop stop-color="'+accent+'" stop-opacity=".62"/><stop offset=".45" stop-color="'+base+'" stop-opacity=".4"/><stop offset="1" stop-color="'+base+'" stop-opacity="0"/></radialGradient>'+
 '<radialGradient id="softwhite"><stop stop-color="#ffffff" stop-opacity=".98"/><stop offset=".58" stop-color="#ecf1f8" stop-opacity=".94"/><stop offset=".85" stop-color="#dae5f4" stop-opacity=".24"/><stop offset="1" stop-color="#dae5f4" stop-opacity="0"/></radialGradient>'+
 '<linearGradient id="ribbon" x1="0" y1="0" x2="1" y2="0"><stop stop-color="'+base+'" stop-opacity="0"/><stop offset=".35" stop-color="'+base+'" stop-opacity=".8"/><stop offset=".72" stop-color="'+accent+'" stop-opacity=".93"/><stop offset="1" stop-color="'+accent+'" stop-opacity=".16"/></linearGradient>'+
 '<linearGradient id="shine"><stop stop-color="'+accent+'" stop-opacity="0"/><stop offset=".64" stop-color="'+accent+'" stop-opacity=".75"/><stop offset=".83" stop-color="#ffffff" stop-opacity=".91"/><stop offset="1" stop-color="'+accent+'" stop-opacity="0"/></linearGradient>'+
 '<linearGradient id="end" x1="0" y1="0" x2="0" y2="1"><stop stop-color="#02040a" stop-opacity="0"/><stop offset="1" stop-color="#02040a" stop-opacity=".96"/></linearGradient>'+
 '<filter id="blur" x="-.3" y="-.3" width="1.6" height="1.6"><feGaussianBlur stdDeviation="17"/></filter>'+
 '<filter id="shadow" x="-.3" y="-.3" width="1.6" height="1.6"><feGaussianBlur in="SourceAlpha" stdDeviation="12" result="b"/><feOffset in="b" dx="0" dy="10" result="o"/><feFlood flood-color="#000000" flood-opacity=".5" result="f"/><feComposite in="f" in2="o" operator="in" result="s"/><feMerge><feMergeNode in="s"/><feMergeNode in="SourceGraphic"/></feMerge></filter></defs>'+
 '<image width="1920" height="1080" preserveAspectRatio="xMidYMid slice" xlink:href="'+bg+'"/><rect width="1920" height="1080" fill="url(#tint)"/>'+
 '<ellipse cx="1320" cy="410" rx="800" ry="650" fill="url(#halo)"/>'+
 '<image x="1290" y="-180" width="900" height="900" opacity=".045" xlink:href="'+href+'"/>'+
 '<path d="M-80 290C550 -170 940 210 1980 -50L1980 100C1000 300 500 -70-80 370Z" fill="url(#ribbon)" opacity=".37"/>'+
 '<path d="M-80 295C550 -170 940 210 1980 -50" stroke="'+accent+'" stroke-width="24" opacity=".38" filter="url(#blur)" fill="none"/>'+
 '<path d="M-80 295C550 -170 940 210 1980 -50" stroke="url(#shine)" stroke-width="3" fill="none"/>'+
 '<path d="M-60 870C680 1120 1240 920 1980 540L1980 730C1220 1090 650 1170-60 960Z" fill="url(#ribbon)" opacity=".65"/>'+
 '<path d="M-60 870C680 1120 1240 920 1980 540" stroke="'+accent+'" stroke-width="44" opacity=".28" filter="url(#blur)" fill="none"/>'+
 '<path d="M-60 870C680 1120 1240 920 1980 540" stroke="url(#shine)" stroke-width="7" fill="none"/>'+
 '<path d="M-60 940C700 1150 1260 1000 1980 650" stroke="url(#ribbon)" stroke-width="4" fill="none" opacity=".66"/>'+
 '<rect width="1920" height="1080" fill="url(#shade)"/>'+
 '<rect y="865" width="1920" height="215" fill="url(#end)"/>'+
 contrast+
 '<image x="985" y="205" width="490" height="490" preserveAspectRatio="xMidYMid meet" filter="url(#shadow)" xlink:href="'+href+'"/>'+
 '<text x="1230" y="806" text-anchor="middle" fill="#ffffff" font-family="DejaVu Sans,sans-serif" font-weight="700" font-size="'+textSize+'" letter-spacing="2">'+escape(name)+'</text>'+
 '<rect x="1140" y="850" width="180" height="4" rx="2" fill="'+accent+'"/></svg>');
}
async function cleanLogo(bytes){
 const {data,info}=await sharp(bytes,{limitInputPixels:4000000}).rotate().ensureAlpha().raw().toBuffer({resolveWithObject:true});
 const w=info.width,h=info.height;let translucent=0;
 for(let j=3;j<data.length;j+=4)if(data[j]<30)translucent++;
 // Keep the original logo; only strip a connected plain white canvas.
 if(translucent<w*h*.01){
  const seen=new Uint8Array(w*h),queue=new Int32Array(w*h);let head=0,tail=0;
  function add(i){if(seen[i])return;seen[i]=1;const j=i*4;const a=data[j],b=data[j+1],c=data[j+2];if(Math.min(a,b,c)<245||Math.max(a,b,c)-Math.min(a,b,c)>7)return;queue[tail++]=i;}
  for(let x=0;x<w;x++){add(x);add((h-1)*w+x);}for(let y=0;y<h;y++){add(y*w);add(y*w+w-1);}
  while(head<tail){const i=queue[head++];data[i*4+3]=0;const x=i%w,y=Math.floor(i/w);if(x>0)add(i-1);if(x<w-1)add(i+1);if(y>0)add(i-w);if(y<h-1)add(i+w);}
 }
 let minX=w,minY=h,maxX=-1,maxY=-1,bright=0,n=0;
 for(let y=0;y<h;y++)for(let x=0;x<w;x++){const j=(y*w+x)*4;if(data[j+3]<70)continue;minX=Math.min(minX,x);maxX=Math.max(maxX,x);minY=Math.min(minY,y);maxY=Math.max(maxY,y);bright+=(.2126*data[j]+.7152*data[j+1]+.0722*data[j+2]);n++;}
 if(!n)throw Error("empty competition logo");
 const png=await sharp(data,{raw:{width:w,height:h,channels:4}}).extract({left:minX,top:minY,width:maxX-minX+1,height:maxY-minY+1}).png().toBuffer();
 return {png,light:bright/n>135};
}
// Build-time full-resolution JPEG copies. Keep originals and use a copy only when
// the savings are substantial; never resize, crop or change chroma sampling.
async function buildFastHeroes(ids){
 const fastOut=path.join(__dirname,"..","assets","heroes-tv");
 await fs.rm(fastOut,{recursive:true,force:true});
 await fs.mkdir(fastOut,{recursive:true});
 let before=0,after=0,optimized=0;
 for(const id of ids){
   const source=await fs.readFile(path.join(out,id+".jpg"));
   before+=source.length;
   let selected=source.length;
   try{
     const image=sharp(source,{limitInputPixels:30000000});
     const original=await image.metadata();
     const copy=await image.jpeg({quality:92,chromaSubsampling:"4:4:4",mozjpeg:true,progressive:false}).toBuffer();
     const result=await sharp(copy).metadata();
     if(result.width!==original.width||result.height!==original.height)throw Error("resolution changed");
     if(copy.length<=source.length*0.85){
       await fs.writeFile(path.join(fastOut,id+".jpg"),copy);
       selected=copy.length;optimized++;
     }
   }catch(error){console.warn("HERO_FAST_KEEP_ORIGINAL",id,error.message);}
   after+=selected;
 }
 console.log("HERO_FAST_BUILD",JSON.stringify({optimized,total:ids.length,before,after,savedPercent:Math.round((1-after/before)*100)}));
}
// Build mobile crops from approved originals, without altering the TV artwork.
async function buildMobileHeroes(ids){
 const dir=path.join(__dirname,"..","assets","heroes-mobile");
 await fs.rm(dir,{recursive:true,force:true});
 await fs.mkdir(dir,{recursive:true});
 let built=0;
 for(const id of ids){
   try{
     const source=await fs.readFile(path.join(out,id+".jpg"));
     const meta=await sharp(source).metadata();
     const height=meta.height, width=Math.round(height*4/5);
     if(!height||width>meta.width||width<1)throw Error("invalid mobile crop");
     // Preserve approved crops; calibrate logo centers from mobile screenshots.
     // Champions screenshot: center was about 29px right on a 698px display.
     const anchor=({2:0.709,61:0.676,135:0.670,136:0.668})[id]??0.69;
     const left=Math.max(0,Math.min(meta.width-width,Math.round(meta.width*anchor-width/2)));
     const result=await sharp(source).extract({left,top:0,width,height})
       .jpeg({quality:90,chromaSubsampling:"4:4:4",mozjpeg:true}).toBuffer();
     const check=await sharp(result).metadata();
     if(check.width!==width||check.height!==height)throw Error("wrong mobile dimensions");
     await fs.writeFile(path.join(dir,id+".jpg"),result);
     built++;
     console.log("HERO_MOBILE_BUILD",JSON.stringify({id,left,width,height,bytes:result.length}));
   }catch(e){console.warn("HERO_MOBILE_BUILD_FALLBACK",id,e.message);}
 }
 console.log("HERO_MOBILE_COMPLETE",JSON.stringify({built,total:ids.length}));
}
async function main(){
 await fs.mkdir(out,{recursive:true});
 let photo=null;
 // Copa America is not in the supplied collection; the existing runtime fallback remains available.
 if(await fs.access(path.join(out,"2.jpg")).then(()=>true,()=>false)){
   const expected=[1, 2, 3, 4, 5, 6, 10, 11, 13, 15, 39, 45, 48, 61, 66, 78, 81, 88, 94, 135, 136, 137, 140, 143, 531, 547, 848, 960];
   await Promise.all(expected.map(id=>fs.access(path.join(out,id+".jpg"))));
   await buildFastHeroes(expected);
   try{await buildMobileHeroes(expected);}catch(e){console.warn("HERO_MOBILE_BUILD_FALLBACK",e.message);}
   console.log("STATIC_HERO_COLLECTION_PRESENT", "Using supplied assets; missing legacy HERO uses runtime fallback");return;
 }
 for(const id of Object.keys(leagues)){
   const target=path.join(out,id+".jpg");
   try{await fs.access(target);console.log("STATIC_HERO_PRESERVED",id);continue;}catch(e){if(e.code!=="ENOENT")throw e;}
   // Legacy generated assets are optional; curated HERO files are never regenerated.
   try {
     if(!photo){const source=await retry(stadiumURL);photo=await sharp(source,{limitInputPixels:12000000}).resize(1920,1080,{fit:"cover"}).grayscale().jpeg({quality:86}).toBuffer();}
     const raw=await retry("https://media.api-sports.io/football/leagues/"+id+".png");
     const logo=await cleanLogo(raw);
     const jpg=await sharp(art(id,logo.png,photo,logo.light),{limitInputPixels:4000000}).jpeg({quality:91,chromaSubsampling:"4:4:4"}).toBuffer();
     const meta=await sharp(jpg).metadata();if(meta.width!==1920||meta.height!==1080)throw Error("wrong artwork dimensions");
     await fs.writeFile(path.join(out,id+".jpg"),jpg);
     console.log("STATIC_HERO",id,leagues[id][0],jpg.length);
   }catch(e){console.warn("STATIC_HERO_OPTIONAL_FALLBACK",id,e.message);}
 }
 console.log("STATIC_HERO_COMPLETE",Object.keys(leagues).length);
}
main().catch(e=>{console.error("STATIC_HERO_BUILD_FAILED",e.message);process.exitCode=1;});
