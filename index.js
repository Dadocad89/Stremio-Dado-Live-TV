const express = require("express");
const sharp = require("sharp");
const crypto = require("crypto");
const {AsyncLocalStorage}=require("async_hooks");
const http = require("http");
const https = require("https");
const { Resolver } = require("dns").promises;
const { isIP } = require("net");

sharp.concurrency(1);
sharp.cache({ memory: 16, files: 0, items: 32 });

const app = express();
app.use(express.json());
app.use((req,res,next)=>{
  res.set("Access-Control-Allow-Origin","*");
  res.set("Access-Control-Allow-Methods","GET, HEAD, POST, OPTIONS");
  res.set("Access-Control-Allow-Headers","Content-Type");
  if(req.method==="OPTIONS")return res.sendStatus(204);
  next();
});

// Temporary HERO client diagnostic: only normalized device hints; no URLs, IPs or credentials.
app.use((req,res,next)=>{
  if(req.method!=="GET"&&req.method!=="HEAD")return next();
  const kind=/\/meta\/tv\/[^/]+\.json$/.test(req.path)?"meta":/^\/artwork\/league-hero-v[1-6]\/\d{1,4}\.jpg$/.test(req.path)?"image":null;
  if(!kind)return next();
  const ua=String(req.headers["user-agent"]||"").slice(0,512);
  const platform=String(req.headers["sec-ch-ua-platform"]||"").toLowerCase();
  const mobile=req.headers["sec-ch-ua-mobile"]==="?1";
  const family=/webos|web0s|netcast/i.test(ua)||platform.includes("webos")?"webos":/android tv|google tv|smart-tv|smarttv|tizen|aft[bmst]/i.test(ua)?"tv":/android/i.test(ua)||platform.includes("android")?"android":/iphone|ipad|ipod/i.test(ua)||/ios/.test(platform)?"ios":/okhttp/i.test(ua)?"okhttp":/darwin|cfnetwork/i.test(ua)?"apple-network":/nuvio/i.test(ua)?"nuvio-unspecified":/mozilla|chrome|safari/i.test(ua)?"browser-unspecified":ua?"other":"missing";
  const hints={kind,family,mobile,okhttp:/okhttp/i.test(ua),nuvio:/nuvio/i.test(ua),webos:/webos|web0s|netcast/i.test(ua),android:/android/i.test(ua),tv:/android tv|google tv|smart-tv|smarttv|tizen/i.test(ua)};
  if(kind==="image")hints.hero=Number(req.path.match(/(\d{1,4})\.jpg$/)[1]);
  console.log("HERO_CLIENT_DIAG",JSON.stringify(hints));
  const started=process.hrtime.bigint();
  res.once("finish",()=>{
    const ms=Number(process.hrtime.bigint()-started)/1e6;
    console.log("HERO_REQUEST_TIME",JSON.stringify({kind,family,hero:hints.hero,status:res.statusCode,ms:Math.round(ms*10)/10,bytes:Number(res.getHeader("Content-Length"))||0}));
  });
  next();
});

const PORT = process.env.PORT || 3000;

const STREMVERSE =
"https://stremverse1.alwaysdata.net/1q1YqqVKyUgp3DFGqBQA";

const HIGHFLY =
  "https://sports.highfly.to/eyJpbmNsdWRlU3BvcnRzIjpbImZvb3RiYWxsIl0sImZyZWVVc2VySWQiOiI5ZTQ1YzZkNC1mMzBkLTQ3MTQtYmJjMy0wNzhjNmFiOTU1NzIuM2FkYzViYTE3YTE0NmUyMiJ9";

const HIGHFLY_BACKUPS = [
  "https://sportsfree.highfly.to/eyJpbmNsdWRlU3BvcnRzIjpbImZvb3RiYWxsIl19",
  "https://sportsfree-us2.highfly.to/eyJpbmNsdWRlU3BvcnRzIjpbImZvb3RiYWxsIl19"
];

let preferredHighflyBase = HIGHFLY;

// Keep the configured manifest (which may include proxy credentials) out of Git.
const EASYSPORTS_MANIFEST_URL = process.env.EASYSPORTS_MANIFEST_URL || "";
const esCaches=new Map(),esPending=new Map(),scope=new AsyncLocalStorage();

function legacyEasySportsBase() {
  if (!EASYSPORTS_MANIFEST_URL) return null;
  try {
    const url = new URL(EASYSPORTS_MANIFEST_URL);
    if (url.protocol !== "https:" ||
        url.hostname !== "easysports.realbestia.com" ||
        !url.pathname.endsWith("/manifest.json") ||
        url.search || url.hash) return null;
    return url.href.slice(0, -"/manifest.json".length);
  } catch {
    return null;
  }
}



function easySportsBase(){const p=scope.getStore();return p?p.base:legacyEasySportsBase();}
function profileKey(){return scope.getStore()?.key||"legacy";}
function sourceEnabled(source){const selected=scope.getStore()?.sources;return !selected||selected.includes(source);}
function selectedProfileKey(base,sources){return (base?crypto.createHash("sha256").update(base).digest("hex"):"no-es")+":"+sources.slice().sort().join(",");}
function proxyURL(v){try{if(typeof v!=="string"||v.length>400)return "";const u=new URL(v.trim());return ["http:","https:"].includes(u.protocol)&&u.hostname&&!u.username&&!u.password&&!u.search&&!u.hash&&u.pathname==="/"?u.origin:"";}catch{return "";}}
function proxyTemplate(){
  try{
    const u=new URL(legacyEasySportsBase()),parts=u.pathname.split("/").filter(Boolean),matches=[];
    for(let i=0;i<parts.length;i++){
      try{
        const cfg=JSON.parse(Buffer.from(decodeURIComponent(parts[i]),"base64url").toString("utf8"));
        if(!cfg||typeof cfg!=="object"||Array.isArray(cfg))continue;
        const fields=[];
        function walk(o,path=[]){for(const [k,v] of Object.entries(o)){const p=[...path,k];if(v&&typeof v==="object"&&!Array.isArray(v))walk(v,p);else fields.push({p,v,k:p.join("").toLowerCase().replace(/[^a-z0-9]/g,"")});}}
        walk(cfg);
        const urls=fields.filter(f=>proxyURL(f.v));
        const pw=fields.filter(f=>typeof f.v==="string"&&/(?:password|passwd|pwd|pass|secret|apikey|apitoken|proxykey|epkey|mfpkey|pkey|^key$|^token$)/.test(f.k));
        if(urls.length!==1||pw.length>1||fields.some(f=>!urls.includes(f)&&!pw.includes(f)&&f.v&&/(?:auth|credential|token|key|password|secret)/.test(f.k)))continue;
        matches.push({u,parts,i,cfg,url:urls[0].p,pw:pw[0]?.p});
      }catch{}
    }
    return matches.length===1?matches[0]:null;
  }catch{return null;}
}
function easySportsSchema(){
  const output={legacyConfigured:!!legacyEasySportsBase(),segments:[],recognized:!!(proxyTemplate()||pipeTemplate())};
  try{
    const u=new URL(legacyEasySportsBase());
    for(const part of u.pathname.split("/").filter(Boolean)){
      const raw=decodeURIComponent(part);
      const buf=Buffer.from(raw,"base64url");
      const decoded=buf.toString("utf8");
      const shape=v=>({length:v.length,printable:[...v].filter(c=>c.charCodeAt(0)>=32&&c.charCodeAt(0)<=126).length,
        startsObject:v.trimStart().startsWith("{"),startsArray:v.trimStart().startsWith("["),startsQuote:v.trimStart().startsWith('"'),
        startsHttp:/^https?:\/\//i.test(v),containsHttp:/https?:\/\//i.test(v),containsEncodedHttp:/https?%3a/i.test(v),
        percent: v.includes("%"), equals:v.includes("="), ampersand:v.includes("&"), pipe:v.includes("|"), colon:v.includes(":"), semicolon:v.includes(";"), comma:v.includes(","),
        base64Like:/^[A-Za-z0-9+/_=-]+$/.test(v),hexLike:/^[0-9a-f]+$/i.test(v)});
      const seg={encoded:shape(raw),decoded:shape(decoded),byteLength:buf.length,
        gzip:buf[0]===31&&buf[1]===139,zlib:buf[0]===120,utf8Bom:buf[0]===239&&buf[1]===187&&buf[2]===191};
      let cfg;
      for(const [format,value] of [["raw",raw],["base64",decoded],["base64-url-escaped",(()=>{try{return decodeURIComponent(decoded)}catch{return ""}})()],["double-base64",Buffer.from(decoded,"base64url").toString("utf8")]]){
        try{let p=JSON.parse(value);if(typeof p==="string")p=JSON.parse(p);if(p&&typeof p==="object"){cfg=p;seg.format=format;break;}}catch{}
      }
      if(cfg){
        seg.fields=[];
        const walk=(o,path=[],depth=0)=>{if(depth>5||!o||typeof o!=="object"||Array.isArray(o))return;for(const [k,v] of Object.entries(o).slice(0,40)){const p=[...path,/^[a-zA-Z][a-zA-Z0-9_-]{0,35}$/.test(k)?k:"[redacted-key]"];if(v&&typeof v==="object"&&!Array.isArray(v))walk(v,p,depth+1);else seg.fields.push({field:p.join("."),type:typeof v,url:!!proxyURL(v),empty:v===""||v===null});}};
        walk(cfg);
      }
      if(decoded.includes("|"))seg.pipeFields=decoded.split("|").map((v,index)=>({index,length:v.length,isURL:!!proxyURL(v),isAddonOrigin:proxyURL(v)===u.origin,isKnownSwitch:/^(?:|true|false|0|1|on|off|yes|no|all|auto|direct|proxy|easyproxy|mediaflow|it|en|ita|eng)$/i.test(v)}));
      output.segments.push(seg);
    }
  }catch{}
  return output;
}
// EasySports also uses Base64-encoded pipe-delimited settings.
function pipeTemplate(base=legacyEasySportsBase()){
  try{
    const u=new URL(base),parts=u.pathname.split("/").filter(Boolean);
    if(parts.length!==1)return null;
    const raw=decodeURIComponent(parts[0]);
    if(!/^[A-Za-z0-9+/_=-]+$/.test(raw))return null;
    const decoded=Buffer.from(raw,"base64url").toString("utf8");
    const fields=decoded.split("|");
    if(fields.length<2||fields.length>12||!proxyURL(fields[0])||fields.some(x=>/[\x00-\x1f\x7f\ufffd]/.test(x)))return null;
    // Preserve only recognized non-secret switches after the URL and password.
    // Unknown trailing fields must not be copied into another user's config.
    if(fields.slice(2).some((x,i)=>{
      if(/^(?:|true|false|0|1|on|off|yes|no|all|auto|direct|proxy|easyproxy|mediaflow|it|en|ita|eng)$/i.test(x))return false;
      // Only the known public EasySports origin can be preserved as an extra URL.
      return !(i===1&&fields.length===4&&proxyURL(x)===u.origin);
    }))return null;
    return {origin:u.origin,fields,padded:raw.endsWith("="),standard:/[+/]/.test(raw)};
  }catch{return null;}
}
function buildPipeBase(url,password,t=pipeTemplate()){
  const normalized=proxyURL(url);
  if(!t||!normalized||typeof password!=="string"||/[|\x00-\x1f\x7f]/.test(password))return null;
  const fields=[normalized,password,...t.fields.slice(2)];
  let encoded=Buffer.from(fields.join("|"),"utf8").toString(t.standard?"base64":"base64url");
  if(t.padded)encoded+="=".repeat((4-encoded.length%4)%4);
  else encoded=encoded.replace(/=+$/,"");
  return t.origin+"/"+encodeURIComponent(encoded);
}

function personalBase(url,password){
  const pipe=pipeTemplate();if(pipe)return buildPipeBase(url,password||"",pipe);
  const t=proxyTemplate();if(!t||!proxyURL(url)||(!t.pw&&password))return null;
  function set(path,value){let o=t.cfg;for(const k of path.slice(0,-1))o=o[k];o[path.at(-1)]=value;}
  set(t.url,proxyURL(url));if(t.pw)set(t.pw,password||"");
  t.parts[t.i]=Buffer.from(JSON.stringify(t.cfg)).toString("base64url");
  return t.u.origin+"/"+t.parts.join("/");
}
function encryptionKey(){const k=process.env.DADO_CONFIG_KEY||"";return /^[a-f0-9]{64}$/i.test(k)?Buffer.from(k,"hex"):null;}
function seal(v){const k=encryptionKey();if(!k)throw Error("Missing key");const iv=crypto.randomBytes(12),c=crypto.createCipheriv("aes-256-gcm",k,iv);const b=Buffer.concat([c.update(JSON.stringify(v)),c.final()]);return Buffer.concat([iv,c.getAuthTag(),b]).toString("base64url");}
function unseal(v){try{const b=Buffer.from(v,"base64url"),d=crypto.createDecipheriv("aes-256-gcm",encryptionKey(),b.subarray(0,12));d.setAuthTag(b.subarray(12,28));return JSON.parse(Buffer.concat([d.update(b.subarray(28)),d.final()]).toString());}catch{return null;}}
/* =========================================================
   NORMALIZZAZIONE
========================================================= */

function normalize(str = "") {
  return str
    .toLowerCase()
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/\b(fc|cf|ac|ssc|ss|as)\b/g, " ")
    .replace(/[^a-z0-9]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}


/* =========================================================
   FILTRO
========================================================= */

/* =========================================================
   FILTRO
========================================================= */

function unwanted(name = "") {
  const n = normalize(name);

  // Always exclude women's and youth competitions, regardless of provider.
  // Second teams (II, B, Reserves) are handled per opponent below instead:
  // Inter vs Ajax II is a legitimate match for the selected first team.
  return (
    /\b(women|woman|womens|female|femminile|femminili|femenino|feminino|feminine|feminin|frauen|ladies)\b/.test(n) ||
    /\b(u\s?(15|16|17|18|19|20|21|22|23)|under\s?(15|16|17|18|19|20|21|22|23))\b/.test(n) ||
    /\b(youth|giovanili|giovanile|primavera|academy)\b/.test(n)
  );
}


/*
   Squadre interessanti.
   Niente frammenti corti:
   evitiamo falsi positivi.
*/

const wantedTeams = [

  // ITALIA
  "inter",
  "milan",
  "juventus",
  "napoli",
  "roma",
  "lazio",
  "atalanta",
  "bologna",
  "fiorentina",
  "torino",
  "genoa",
  "udinese",
  "cagliari",
  "lecce",
  "parma",
  "verona",
  "como",
  "cremonese",
  "sassuolo",
  "pisa",
  "sampdoria",
  "palermo",
  "bari",
  "spezia",
  "cesena",
  "catanzaro",
  "modena",
  "reggiana",
  "mantova",
  "sudtirol",
  "carrarese",
  "avellino",
  "pescara",
  "monza",
  "empoli",
  "venezia",
  "frosinone",


  // EUROPA
  "real madrid",
  "barcelona",
  "atletico madrid",
  "athletic club",
  "villarreal",
  "real betis",
  "sevilla",

  "manchester city",
  "manchester united",
  "liverpool",
  "arsenal",
  "chelsea",
  "tottenham",
  "newcastle",

  "bayern",
  "borussia dortmund",
  "bayer leverkusen",

  "psg",
  "paris saint germain",

  "marseille",
  "monaco",

  "benfica",
  "porto",
  "sporting",

  "ajax",
  "psv",
  "feyenoord",


  // NAZIONALI
  "italy",
  "italia",
  "france",
  "germany",
  "deutschland",
  "spain",
  "espana",
  "england",
  "portugal",
  "netherlands",
  "holland",
  "belgium",
  "croatia",
  "argentina",
  "brazil",
  "uruguay",
  "colombia",
  "mexico",
  "united states",
  "usa",
  "japan",
  "morocco"
];



/*
   Alias solo dove il nome cambia davvero.
*/

const aliases = {

  inter: [
    "internazionale",
    "inter milan",
    "inter milano"
  ],

  milan: [
    "ac milan"
  ],

  napoli: [
    "ssc napoli"
  ],

  roma: [
    "as roma"
  ],

  lazio: [
    "ss lazio"
  ],

  juventus: [
    "juventus fc",
    "juve"
  ],

  psg: [
    "paris saint germain",
    "paris saint-germain"
  ],

  bayern: [
    "bayern munich",
    "bayern munchen"
  ],

  barcelona: [
    "fc barcelona"
  ],

  atletico: [
    "atletico de madrid"
  ],

  manchester: [
    "manchester utd",
    "man united"
  ]
};



// Match whole team names, never incidental substrings (USA in Jerusalem).
function hasTeamTerm(value = "", term = "") {
  const haystack = normalize(value);
  const needle = normalize(term);
  return Boolean(needle) && (` ${haystack} `).includes(` ${needle} `);
}

// Prefer actual opponents rather than competition headings.
// Examples: "Netherlands - Eerste Divisie: Ajax II vs De Graafschap"
// and "Serie A: Inter vs Ajax II".
function getMatchSides(name = "") {
  const raw = String(name).replace(/\s+/g, " ").trim();
  const versus = /\s+(?:vs?\.?|versus|x)\s+/i.exec(raw);
  if (versus) {
    const left = raw.slice(0, versus.index).split(":").pop().trim();
    const right = raw.slice(versus.index + versus[0].length).split("|")[0].trim();
    if (left && right) return [left, right];
  }

  // Some sources use "Team A - Team B" instead of "vs".
  const suffix = raw.includes(":") ? raw.split(":").pop().trim() : raw;
  const separated = suffix.split(/\s+[-–—]\s+/).map(s => s.trim()).filter(Boolean);
  if (separated.length === 2) return separated;

  return [];
}

// II/B/Reserves are an opponent attribute, not a blanket match exclusion.
function isReserveTeamSide(value = "") {
  const n = normalize(value);
  // Willem II is the senior club name, not a reserve-team suffix.
  if(/^willem ii(?: tilburg)?$/.test(n))return false;
  return /\b(ii|iii|iv|b|reserves?|b team|team b|second team)\b/.test(n);
}

const selectedTeamNames = [
  ...wantedTeams,
  ...Object.values(aliases).flat()
];

function isSelectedFirstTeam(value = "") {
  return !isReserveTeamSide(value) &&
    selectedTeamNames.some(team => hasTeamTerm(value, team));
}

function wantedEvent(name = "") {
  if (unwanted(name)) return false;

  // League headings are not match events. Do not mistake "Liga Portugal"
  // for a match involving the Portugal national team.
  if (/^\s*(?:liga|league|campionato|championship)\s+/i.test(String(name)) &&
      getMatchSides(name).length === 0) return false;

  const sides = getMatchSides(name);
  if (sides.length === 2) {
    return sides.some(isSelectedFirstTeam);
  }

  // Conservative fallback for uncommon provider event titles.
  // Strip a league prefix when available; still match complete words.
  const fallback = String(name).includes(":")
    ? String(name).split(":").pop()
    : String(name);
  return isSelectedFirstTeam(fallback);
}


/* =========================================================
   FETCH JSON
========================================================= */

async function getJsonRaw(url, timeoutMs = 12000, parentSignal = null) {
  const controller = new AbortController();
  const abortFromParent = () => controller.abort();
  if (parentSignal) {
    if (parentSignal.aborted) controller.abort();
    else parentSignal.addEventListener("abort", abortFromParent, { once: true });
  }
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const response = await fetch(url, {
      signal: controller.signal,
      headers: { "User-Agent": "Stremio-LIVE/3.0" }
    });

    if (!response.ok) {
      const error=new Error(`Upstream HTTP ${response.status}`);
      error.upstreamStatus=response.status;
      const retry=response.headers.get("retry-after");
      if(retry){
        const seconds=/^\d+$/.test(retry.trim())?Number(retry)*1000:Date.parse(retry)-Date.now();
        if(Number.isFinite(seconds)&&seconds>0)error.retryAfterMs=seconds;
      }
      throw error;
    }

    return await response.json();
  } finally {
    clearTimeout(timer);
    if (parentSignal) parentSignal.removeEventListener("abort", abortFromParent);
  }
}

// Try a backup if the preferred Highfly host is still slow after 2.5 seconds.
// The first successful JSON response wins; outstanding requests are aborted.
// A responsive primary host does not trigger any backup traffic.
async function getJson(url) {
  if (!url.startsWith(`${HIGHFLY}/`)) {
    return getJsonRaw(url);
  }

  const suffix = url.slice(HIGHFLY.length);
  const bases = [...new Set([preferredHighflyBase, HIGHFLY, ...HIGHFLY_BACKUPS])];
  const controller = new AbortController();
  const timers = [];
  const started = Array(bases.length).fill(false);
  let completed = 0;
  let settled = false;
  let lastError;

  try {
    return await new Promise((resolve, reject) => {
      function launch(index) {
        if (settled || started[index]) return;
        started[index] = true;
        const base = bases[index];

        getJsonRaw(
          `${base}${suffix}`,
          base === HIGHFLY ? 8000 : 5000,
          controller.signal
        ).then(json => {
          if (settled) return;
          settled = true;
          if (preferredHighflyBase !== base) {
            console.log("Highfly source switched to", base.split("/")[2]);
            preferredHighflyBase = base;
          }
          resolve(json);
          controller.abort();
        }).catch(error => {
          if (settled) return;
          lastError = error;
          completed += 1;
          console.warn("Highfly source unreachable:", base.split("/")[2], String(error));
          const next = started.findIndex(value => !value);
          if (next !== -1) launch(next);
          else if (completed === bases.length) {
            settled = true;
            reject(lastError);
          }
        });
      }

      launch(0);
      for (let i = 1; i < bases.length; i++) {
        timers.push(setTimeout(() => launch(i), i * 2500));
      }
    });
  } finally {
    for (const timer of timers) clearTimeout(timer);
    controller.abort();
  }
}


/* =========================================================
   FONTI
========================================================= */

const PROVIDER_CATALOGS = [

  {
    source: "sv",

    url:
      `${STREMVERSE}/catalog/tv/` +
      `stremverse_live_events/genre=Football.json`
  },

  {
    source: "hf",

    url:
      `${HIGHFLY}/catalog/sport/` +
      `sports_live.json`
  },

  {
    source: "hf",

    url:
      `${HIGHFLY}/catalog/sport/` +
      `sports_today.json`
  },

  {
    source: "hf",

    url:
      `${HIGHFLY}/catalog/sport/` +
      `sports_football.json`
  }
];


/* =========================================================
   RECUPERO EVENTI
========================================================= */

// Classify the sport before checking team names: England, Barcelona etc.
// can also refer to cricket, basketball and other sports.
function sportText(value) {
  if (Array.isArray(value)) return value.map(sportText).join(" ");
  if (value && typeof value === "object") return sportText(value.name || value.title || value.id || "");
  return String(value || "").normalize("NFD").replace(/[\u0300-\u036f]/g, "")
    .toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
}
function isOtherSport(value) {
  return /\b(?:basketball|basket|pallacanestro|baloncesto|nba|wnba|euroleague|cricket|ipl|bbl|t20|odi|baseball|mlb|softball|rugby|nfl|ncaa football|american football|football americano|futbol americano|australian football|aussie rules|gaelic football|hockey|nhl|tennis|atp|wta|volleyball|pallavolo|handball|darts|snooker|boxing|mma|ufc|wrestling|motorsport|formula 1|f1|golf|cycling|esports|futsal|beach soccer)\b/.test(sportText(value));
}
function isFootballSport(value) {
  const t = sportText(value);
  return !isOtherSport(t) && /\b(?:football|soccer|calcio|futbol|futebol|association football)\b/.test(t);
}
function easySportsFootballMeta(meta, catalog) {
  const structured = [meta.sport, meta.sportName, meta.genre, meta.genres,
    meta.category, meta.categories, meta.league, meta.competition];
  const title = [meta.name, meta.title, meta.id];
  // A mixed-catalog event must supply affirmative football evidence.
  if (structured.some(isOtherSport) || title.some(isOtherSport)) return false;
  if (isOtherSport(meta.description)) return false;
  return catalog.footballOnly || structured.some(isFootballSport) ||
    title.some(isFootballSport) || isFootballSport(meta.description) ||
    /\b(?:serie a|serie b|premier league|la liga|bundesliga|ligue 1|uefa|fifa|copa libertadores|copa sudamericana|eredivisie|primeira liga|championship)\b/.test(sportText([...structured, ...title, meta.description]));
}

// Discover the catalog IDs and types from the configured Stremio manifest.
// The existing event filter remains responsible for selecting the wanted teams.
async function discoverEasySportsCatalogs() {
  const base = easySportsBase();
  if (!base) return [];
  let easySportsCatalogCache=esCaches.get(base)||{expires:0,staleUntil:0,catalogs:[]};
  if (easySportsCatalogCache.expires > Date.now()) {
    return easySportsCatalogCache.catalogs;
  }
  try {
    const manifest = await getJsonRaw(`${base}/manifest.json`, 6000);
    const catalogs = [];
    for (const catalog of manifest.catalogs || []) {
      if (!catalog?.id || !catalog.type) continue;
      const extras = Array.isArray(catalog.extra) ? catalog.extra : [];
      const genre = extras.find(extra => extra.name === "genre");
      const football = genre?.options?.find(option => isFootballSport(option));
      const label = [catalog.id, catalog.name, catalog.type];
      if (isOtherSport(label) && !football) continue;
      const footballOnly = !!football || isFootballSport(label);
      const required = [...extras.filter(extra => extra.isRequired).map(extra => extra.name),
        ...(catalog.extraRequired || [])];
      if (required.some(name => name !== "genre" || !football)) continue;
      const suffix = football ? `/genre=${encodeURIComponent(football)}` : "";
      catalogs.push({
        source: "es",
        type: catalog.type,
        url: `${base}/catalog/${encodeURIComponent(catalog.type)}/${encodeURIComponent(catalog.id)}${suffix}.json`,
        footballOnly,
        priority: /live|today|sport/i.test(`${catalog.id} ${catalog.name || ""}`)
      });
    }
    const footballCatalogs = catalogs.filter(catalog => catalog.footballOnly);
    const preferred = catalogs.filter(catalog => catalog.priority);
    const selected = footballCatalogs.length ? footballCatalogs :
      (preferred.length ? preferred : catalogs);
    easySportsCatalogCache = {
      expires: Date.now() + 30 * 60 * 1000,
      staleUntil: Date.now() + 6 * 60 * 60 * 1000,
      catalogs: selected,
      heroCatalogs: easySportsHeroCatalogs(manifest,base,selected)
    };
    rememberBounded(esCaches,base,easySportsCatalogCache,32);
    console.log("ES_HERO_CATALOGS",JSON.stringify(easySportsCatalogCache.heroCatalogs.map(x=>({catalog:x.label,league:x.leagueId||null}))));
    return selected;
  } catch {
    // Never log the configured manifest URL or its credentials.
    console.warn("EasySports manifest unavailable");
    const previous=easySportsCatalogCache.staleUntil>Date.now()?easySportsCatalogCache.catalogs:[];
    easySportsCatalogCache={...easySportsCatalogCache,expires:Date.now()+30*1000,catalogs:previous};
    rememberBounded(esCaches,base,easySportsCatalogCache,32);return previous;
  }
}
function getEasySportsCatalogs(){const base=easySportsBase();if(!base)return Promise.resolve([]);if(esPending.has(base))return esPending.get(base);const work=discoverEasySportsCatalogs().finally(()=>esPending.delete(base));esPending.set(base,work);return work;}

// Additional EasySports catalogs are metadata-only, never merged into cards or streams.
const esHeroIndexes=new Map(),esHeroPending=new Map();
function easySportsHeroCatalogs(manifest,base,selected=[]){
  const found=new Map();
  function add(url,catalog,option,leagueId,priority){
    if(!found.has(url))found.set(url,{source:"es",type:catalog.type,url,leagueId,priority,label:String(catalog.name||catalog.id).slice(0,80)+(option?" / "+String(option).slice(0,50):"")});
  }
  for(const catalog of manifest?.catalogs||[]){
    if(!catalog?.id||!catalog.type)continue;
    const label=[catalog.name,catalog.id,catalog.type].filter(Boolean).join(" ");
    if(isOtherSport(label))continue;
    const extras=Array.isArray(catalog.extra)?catalog.extra:[];
    const required=[...extras.filter(x=>x.isRequired).map(x=>x.name),...(catalog.extraRequired||[])];
    if(required.some(x=>x!=="genre"))continue;
    const genres=extras.find(x=>x.name==="genre")?.options||[];
    const root=base+"/catalog/"+encodeURIComponent(catalog.type)+"/"+encodeURIComponent(catalog.id);
    const league=heroCompetitionId(label);
    for(const option of genres){
      const id=heroCompetitionId(option);
      if(id||isFootballSport(option))add(root+"/genre="+encodeURIComponent(option)+".json",catalog,option,id||league,id?0:1);
    }
    if(!required.includes("genre")&&(league||isFootballSport(label)||/\b(?:live|today|sport|sports|events|upcoming|matches|fixtures|schedule|partite|calcio)\b/.test(sportText(label))))add(root+".json",catalog,"",league,league?0:2);
  }
  for(const x of selected)if(!found.has(x.url))found.set(x.url,{...x,label:"selected football",priority:1});
  return [...found.values()].sort((a,b)=>a.priority-b.priority).slice(0,24);
}
function heroTeamKey(value){
  let t=normalize(cleanPosterText(value)).replace(/\b(?:club|football|futbol|calcio|de|da|do|04)\b/g," ").replace(/\s+/g," ").trim();
  const names={"deportivo a coruna":"deportivo coruna","deportivo la coruna":"deportivo coruna","olympique lyonnais":"lyon","olympique lyon":"lyon","olympique marseille":"marseille","bayern munchen":"bayern","bayern munich":"bayern","man utd":"manchester united","man united":"manchester united","inter milan":"inter","internazionale":"inter","tottenham hotspur":"tottenham","brighton hove albion":"brighton","newcastle united":"newcastle","sporting":"sporting cp","sporting lisbon":"sporting cp","sporting lisboa":"sporting cp","sporting portugal":"sporting cp","sporting clube portugal":"sporting cp","cs maritimo":"maritimo","maritimo m":"maritimo","maritimo madeira":"maritimo","cs maritimo madeira":"maritimo","clube sport maritimo":"maritimo"};
  return names[t]||t;
}
function heroFixtureKey(name){
  const sides=getMatchSides(cleanPosterText(name)).map(openFootballTeamKey);
  return sides.length===2&&sides.every(Boolean)&&sides[0]!==sides[1]?sides.sort().join("|"):"";
}
function heroFixtureRecords(records,event){
  const key=heroFixtureKey(event.name);
  if(!key)return [];
  const now=Date.now();
  const target=(event.timings||[]).filter(t=>Number.isFinite(t?.start)&&timeVisible(t,now));
  const evidence=target.some(t=>t.precise)?target.filter(t=>t.precise):target;
  return (records.get(key)||[]).filter(r=>{
    if(!timeVisible(r.timing,now))return false;
    if(!Number.isFinite(r.timing?.start))return true;
    if(!evidence.length)return (r.timing.precise?r.timing.start>=now-4*60*60*1000:dayKey(r.timing.start)>=dayKey(now))&&dayKey(r.timing.start)<=dayKey(now+7*86400000);
    return evidence.some(t=>dayKey(t.start)===dayKey(r.timing.start)&&(!t.precise||!r.timing.precise||Math.abs(t.start-r.timing.start)<=2*60*60*1000));
  });
}
function heroFixtureMatch(records,event){
  const ids=[...new Set(heroFixtureRecords(records,event).flatMap(r=>r.ids))];
  return ids.length===1?ids[0]:null;
}
function refreshEasySportsHeroIndex(base){
  const cached=esHeroIndexes.get(base);
  if(cached?.expires>Date.now())return Promise.resolve(cached);
  if(esHeroPending.has(base))return esHeroPending.get(base);
  const catalogs=esCaches.get(base)?.heroCatalogs||[];
  if(!catalogs.length)return Promise.resolve(null);
  const work=(async()=>{
    const records=new Map(),failed=[];let succeeded=0,matched=0;
    for(let i=0;i<catalogs.length;i+=3){
      const batch=catalogs.slice(i,i+3);
      const results=await Promise.allSettled(batch.map(providerCatalog));
      results.forEach((result,j)=>{
        if(result.status!=="fulfilled"){failed.push(easySportsCatalogTag(batch[j]));return;}
        succeeded++;
        const catalog=batch[j];
        for(const meta of result.value.metas||[]){
          const name=meta.name||meta.title||"";
          const key=heroFixtureKey(name);
          if(!key||[meta.sport,meta.genres,meta.name,meta.description].some(isOtherSport))continue;
          const ids=heroCompetitionCandidates(meta);
          if(!ids.length&&catalog.leagueId)ids.push(catalog.leagueId);
          if(!ids.length)continue;
          const timing={...matchTiming(meta,"es"),sport:"football"};
          if(!timeVisible(timing))continue;
          if(!records.has(key))records.set(key,[]);
          records.get(key).push({ids,timing});matched++;
        }
      });
    }
    if(!succeeded)return cached||null;
    const result={records,expires:Date.now()+5*60*1000};
    rememberBounded(esHeroIndexes,base,result,12);
    console.log("ES_HERO_INDEX",JSON.stringify({catalogs:catalogs.length,succeeded,fixtures:records.size,matched,failed}));
    return result;
  })().finally(()=>esHeroPending.delete(base));
  esHeroPending.set(base,work);return work;
}
function easySportsHeroForEvent(event,refresh=true){
  const base=sourceEnabled("es")?easySportsBase():null;
  if(!base)return null;
  const cached=esHeroIndexes.get(base);
  if(refresh&&(!cached||cached.expires<Date.now()))void refreshEasySportsHeroIndex(base).catch(()=>{});
  return cached&&cached.expires+10*60*1000>Date.now()?heroFixtureMatch(cached.records,event):null;
}

// Use the existing auxiliary EasySports fixture index as a metadata-only fallback.
// A unique day and competition are required; disagreeing kickoffs remain unconfirmed.
function easySportsDetailTiming(event){
  const base=sourceEnabled("es")?easySportsBase():null;
  const cached=base&&esHeroIndexes.get(base);
  if(!cached||cached.expires+10*60*1000<=Date.now())return null;
  const rows=heroFixtureRecords(cached.records,event);
  const explicit=heroCompetitionId(event.competition);
  const candidates=[...new Set(event.heroCompetitionIds||[])];
  const matching=rows.filter(r=>explicit?r.ids.includes(explicit):!candidates.length||r.ids.some(id=>candidates.includes(id)));
  const leagues=[...new Set(matching.flatMap(r=>r.ids).filter(id=>explicit?id===explicit:!candidates.length||candidates.includes(id)))];
  const timings=matching.map(r=>r.timing).filter(t=>Number.isFinite(t?.start));
  if(leagues.length!==1||!timings.length||new Set(timings.map(t=>dayKey(t.start))).size!==1)return null;
  const precise=timings.filter(t=>t.precise).sort((a,b)=>a.start-b.start);
  if(precise.length&&precise[precise.length-1].start-precise[0].start<=15*60*1000)return precise[0];
  return {...timings[0],precise:false};
}

// Prefer real StremVerse posters, then EasySports and Highfly artwork.
// Preserve the selected image's own shape when merging matching events.
function competitionLabel(meta) {
  for (const value of [meta.competition, meta.league, meta.tournament,
    meta.competitionName, meta.leagueName, meta.tournamentName]) {
    const label = typeof value === "string" ? value :
      (value && typeof value.name === "string" ? value.name : "");
    if (label.trim() && label.trim().length <= 100) return label.trim();
  }
  const name = String(meta.name || meta.title || "");
  const prefix = name.split(":")[0].trim();
  if (name.includes(":") && /\b(?:league|liga|serie|cup|copa|championship|campionato|champions|bundesliga|eredivisie|coppa|uefa)\b/i.test(prefix) &&
      !/\b(?:vs|versus)\b/i.test(prefix) && prefix.length <= 100) return prefix;
  return "";
}

// Hero-only evidence: retain recognized competition IDs without changing poster metadata.
function heroCompetitionCandidates(meta) {
  const values = [meta.competition, meta.league, meta.tournament, meta.competitionName,
    meta.leagueName, meta.tournamentName, meta.championship, meta.genre, meta.genres,
    meta.category, meta.categories, meta.sport, meta.name, meta.title, meta.description];
  function collect(value, depth=0) {
    if (depth>2 || value==null) return [];
    if (Array.isArray(value)) return value.slice(0,20).flatMap(v=>collect(v,depth+1));
    if (typeof value==="object") return [value.name,value.title,value.label].flatMap(v=>collect(v,depth+1));
    if (typeof value!=="string") return [];
    const bounded=value.slice(0,1200);
    const lines=[bounded,...bounded.split(/[\n\r|:;]+/)];
    return lines.flatMap(line=>{
      const id=heroCompetitionId(line);
      return id?[id]:[];
    });
  }
  const structured=[...new Set(values.slice(0,7).flatMap(v=>collect(v)))];
  return structured.length?structured:[...new Set(values.slice(7).flatMap(v=>collect(v)))];
}
function mergeHeroCompetitionIds(a,b) { return [...new Set([...(a||[]),...(b||[])])]; }

function pickArtwork(meta, source) {
  const valid = value => typeof value === "string" && /^https?:\/\//i.test(value.trim());
  const shapes = ["poster", "landscape", "square"];
  const shape = shapes.includes(meta.posterShape) ? meta.posterShape : null;
  const priority = { sv: 0, es: 1, hf: 2 }[source] ?? 3;
  // Keep the landscape card independent from the portrait and competition HERO.
  const landscapePoster = valid(meta.landscapePoster) ? meta.landscapePoster.trim()
    : valid(meta.poster) && (shape || (source === "sv" ? "poster" : "landscape")) === "landscape" ? meta.poster.trim()
    : !valid(meta.poster) && valid(meta.background) ? meta.background.trim() : null;
  // Landscape provider order is independent of the portrait provider order.
  // Within a provider, prefer explicit landscape art over poster/background fallbacks.
  const landscapePriority = { es: 0, sv: 1, hf: 2 }[source] ?? 3;
  const landscapeRank = landscapePoster
    ? landscapePriority * 3 + (valid(meta.landscapePoster) ? 0 : valid(meta.poster) ? 1 : 2)
    : Infinity;
  const landscape = { landscapePoster, landscapeRank };
  if (valid(meta.poster)) return {
    ...landscape,
    poster: meta.poster.trim(),
    posterShape: shape || (source === "sv" ? "poster" : "landscape"),
    posterRank: priority
  };
  if (valid(meta.background)) return {
    ...landscape,
    poster: meta.background.trim(), posterShape: "landscape", posterRank: 10 + priority
  };
  if (valid(meta.logo)) return {
    ...landscape,
    poster: meta.logo.trim(), posterShape: "square", posterRank: 20 + priority
  };
  return { ...landscape, poster: null, posterShape: null, posterRank: Infinity };
}

function preferArtwork(target, candidate) {
  if (candidate.landscapePoster && (!target.landscapePoster || candidate.landscapeRank < target.landscapeRank)) {
    target.landscapePoster = candidate.landscapePoster;
    target.landscapeRank = candidate.landscapeRank;
  }
  if (candidate.poster && (!target.poster || candidate.posterRank < target.posterRank)) {
    target.poster = candidate.poster;
    target.posterShape = candidate.posterShape;
    target.posterRank = candidate.posterRank;
  }
}

// Match dates are evaluated in Italy, not in the server's local time zone.
const MATCH_ZONE = "Europe/Rome";
const MAX_MATCH_MS = 4 * 60 * 60 * 1000;
const matchDateFormat = new Intl.DateTimeFormat("en-CA", {
  timeZone: MATCH_ZONE, year:"numeric", month:"2-digit", day:"2-digit",
  hour:"2-digit", minute:"2-digit", second:"2-digit", hourCycle:"h23"
});
function romeParts(ms) {
  return Object.fromEntries(matchDateFormat.formatToParts(ms)
    .filter(p => p.type !== "literal").map(p => [p.type, Number(p.value)]));
}
function dayKey(ms) {
  const p = romeParts(ms);
  return p.year * 10000 + p.month * 100 + p.day;
}
function romeWallTime(y,m,d,h=0,min=0,sec=0) {
  const wall = Date.UTC(y,m-1,d,h,min,sec);
  const check = new Date(wall);
  if (check.getUTCFullYear() !== y || check.getUTCMonth()+1 !== m ||
      check.getUTCDate() !== d || check.getUTCHours() !== h ||
      check.getUTCMinutes() !== min || check.getUTCSeconds() !== sec) return null;
  let result = wall;
  for (let i=0;i<3;i++) {
    const p = romeParts(result);
    const local = Date.UTC(p.year,p.month-1,p.day,p.hour,p.minute,p.second);
    result += wall-local;
  }
  const p = romeParts(result);
  if (p.year!==y || p.month!==m || p.day!==d || p.hour!==h || p.minute!==min) return null;
  return result;
}
const MONTH_NAMES = {
  jan:1,january:1,gen:1,gennaio:1,feb:2,february:2,febbraio:2,
  mar:3,march:3,marzo:3,apr:4,april:4,aprile:4,may:5,mag:5,maggio:5,
  jun:6,june:6,giu:6,giugno:6,jul:7,july:7,lug:7,luglio:7,
  aug:8,august:8,ago:8,agosto:8,sep:9,sept:9,september:9,set:9,settembre:9,
  oct:10,october:10,ott:10,ottobre:10,nov:11,november:11,novembre:11,
  dec:12,december:12,dic:12,dicembre:12
};
function nearestRomeYear(m,d,now) {
  const y=romeParts(now).year;
  return [y-1,y,y+1].filter(year=>romeWallTime(year,m,d)!==null)
    .sort((a,b)=>Math.abs(romeWallTime(a,m,d)-now)-Math.abs(romeWallTime(b,m,d)-now))[0];
}
function parseMatchDate(value,now=Date.now()) {
  if (value===null || value===undefined || value==="") return null;
  if (typeof value==="number" || (typeof value==="string" && /^\d{10}(?:\d{3})?$/.test(value.trim()))) {
    const n=Number(value), ms=n<1e12?n*1000:n;
    return Number.isFinite(ms) && ms>=Date.UTC(2000,0,1) && ms<Date.UTC(2100,0,1)
      ? {ms,precise:true} : null;
  }
  if (typeof value!=="string") return null;
  const t=value.trim();
  let match=t.match(/^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?(Z|[+-]\d{2}:?\d{2})?)?$/i);
  if (match) {
    const [,y,m,d,h,min,sec,offset]=match;
    const ms=offset?Date.parse(t.replace(" ","T")):romeWallTime(+y,+m,+d,+(h||0),+(min||0),+(sec||0));
    return ms!==null && Number.isFinite(ms)?{ms,precise:!!h}:null;
  }
  // Date-only labels such as 16/11, 16 November or November 16.
  match=t.match(/(?:^|\s)(\d{1,2})[\/.](\d{1,2})(?:[\/.](\d{4}|\d{2}))?(?:[ ,T]+(\d{1,2}):(\d{2}))?(?=$|\s|[,.)])/);
  let y,m,d,h,min;
  if (match) {
    d=+match[1];m=+match[2];y=match[3]?+match[3]:nearestRomeYear(m,d,now);
    if(y<100)y+=2000;h=match[4];min=match[5];
  } else {
    const word=t.toLowerCase().match(/\b(\d{1,2})\s+([a-z]+)\.?(?:[ ,]+(\d{4}))?(?:[ ,]+(\d{1,2}):(\d{2}))?\b/);
    const reverse=t.toLowerCase().match(/\b([a-z]+)\.?\s+(\d{1,2})(?:st|nd|rd|th)?(?:[ ,]+(\d{4}))?(?:[ ,]+(\d{1,2}):(\d{2}))?\b/);
    const w=word && MONTH_NAMES[word[2]]?word:reverse && MONTH_NAMES[reverse[1]]?reverse:null;
    if(!w)return null;
    d=+(w===word?w[1]:w[2]);m=MONTH_NAMES[w===word?w[2]:w[1]];
    y=w[3]?+w[3]:nearestRomeYear(m,d,now);h=w[4];min=w[5];
  }
  if(!y || y<2000 || y>=2100)return null;
  const ms=romeWallTime(y,m,d,+(h||0),+(min||0));
  return ms===null?null:{ms,precise:h!==undefined};
}
function matchTiming(meta,source,now=Date.now()) {
  const statuses=[meta.status,meta.eventStatus,meta.matchStatus,meta.state,
    meta.status?.type,meta.status?.name,meta.status?.short,meta.status?.description,
    meta.status?.type?.name,meta.status?.type?.state]
    .filter(v=>typeof v==="string").map(v=>v.trim().toLowerCase().replace(/[_-]+/g," "));
  const finished=meta.finished===true || meta.isFinished===true || meta.ended===true ||
    statuses.some(v=>/^(?:ft|aet|pen|final|finished|ended|completed|complete|post|full time|match ended|cancelled|canceled|abandoned|postponed|terminata|terminato|rinviata|annullata)$/.test(v));
  const live=meta.isLive===true || statuses.some(v=>/^(?:live|in play|in progress|in|playing|1h|2h|ht|halftime|half time|et|in diretta)$/.test(v));
  let decodedStart=null;
  if(source==="es" && typeof meta.id==="string" && /^[a-z][a-z0-9_-]*:/i.test(meta.id)){
    try{decodedStart=JSON.parse(Buffer.from(meta.id.slice(meta.id.indexOf(":")+1),"base64url").toString("utf8")).s;}catch{}
  }
  const startFields=[["es.id.s",decodedStart],["startTime",meta.startTime],["startDate",meta.startDate],
    ["startsAt",meta.startsAt],["startTimestamp",meta.startTimestamp],["kickoff",meta.kickoff],
    ["kickoffTime",meta.kickoffTime],["timestamp",meta.timestamp],["scheduledAt",meta.scheduledAt],
    ["eventDate",meta.eventDate],["date",meta.date],["released",meta.released],["releaseInfo",meta.releaseInfo]];
  let selected=null;
  for(const [field,value] of startFields){
    const parsed=parseMatchDate(value,now);
    if(parsed && (!selected || (!selected.precise && parsed.precise && dayKey(parsed.ms)===dayKey(selected.ms)))){
      selected={...parsed,field};
      if(parsed.precise)break;
    }
  }
  if(!selected){
    // Only look at textual dates when structured fields are absent.
    for(const [field,value] of [["name",meta.name],["description",meta.description]]){
      const parsed=parseMatchDate(value,now);
      if(parsed){selected={...parsed,field};break;}
    }
  }
  return {start: selected?.ms ?? null, precise: selected?.precise || false,
    field: selected?.field || null, finished, live};
}
function timeDecision(t,now=Date.now()) {
  if(!t)return "unknown";
  if(t.finished)return "finished";
  if(t.start!==null){
    if(t.precise){
      if(now>=t.start+(t.sport==="tennis"?8*60*60*1000:t.sport==="motors"?12*60*60*1000:MAX_MATCH_MS))return "expired";
      return t.start>now?"upcoming":"current";
    }
    return dayKey(t.start)<dayKey(now)?"past-day":dayKey(t.start)>dayKey(now)?"upcoming":"today";
  }
  // A provider may omit timing metadata entirely (e.g. StremVerse).
  // Trust its current catalog membership, without claiming the event is live.
  return t.live?"live-undated":"catalog-undated";
}
function timeVisible(t,now=Date.now()) {
  return !["unknown","finished","expired","past-day"].includes(timeDecision(t,now));
}

// Catalog requests share a short per-endpoint cache. A failed provider can reuse
// its own last successful catalog briefly without delaying unrelated providers.
const providerCatalogCache=new Map();
const providerCatalogInFlight=new Map();
const catalogPerformance={refreshes:0,lastRefreshMs:null,lastCounts:{},sources:{},artwork:{hits:0,misses:0,shared:0,completed:0,failed:0,lastMs:null}};
// EasySports-only recovery: one retry for quick transient failures within the
// existing request budget; no repeat of timed-out, rate-limited or invalid data.
const easySportsCatalogFailures=new Map();
function easySportsFailureKind(error){
  const status=error?.upstreamStatus;
  if(Number.isInteger(status)&&status>=400&&status<=599)return "HTTP_"+status;
  if(error?.name==="AbortError"||error?.name==="TimeoutError")return "TIMEOUT";
  if(error?.name==="SyntaxError")return "INVALID_JSON";
  if(error?.message==="Invalid provider catalog")return "INVALID_CATALOG";
  if(error?.name==="TypeError")return "NETWORK";
  return "OTHER";
}
function easySportsCatalogTag(item){
  // Known public manifest labels identify auxiliary catalog errors without URLs.
  const label=String(item.label||"");
  const known=["Live Now","All Sports","Soccer","Motor Sports","Other Sports","selected football"];
  if(known.includes(label))return label;
  // Never log the full URL, proxy settings, query strings or credentials.
  try{
    const suffix=new URL(item.url).pathname.split("/catalog/").pop();
    const parts=suffix.split("/").slice(0,2);
    return parts.length===2&&parts.every(x=>/^[a-zA-Z0-9_.-]{1,100}$/.test(x))?parts.join("/"):"catalog";
  }catch{return "catalog";}
}
async function fetchEasySportsCatalog(item){
  const deadline=Date.now()+6500;
  try{return await getJsonRaw(item.url,6500);}
  catch(error){
    const kind=easySportsFailureKind(error);
    const transient=["HTTP_500","HTTP_502","HTTP_503","HTTP_504","NETWORK"].includes(kind);
    // Respect explicit Retry-After, and reserve enough time for a useful retry.
    if(!transient||error.retryAfterMs||deadline-Date.now()<2000)throw error;
    await new Promise(resolve=>setTimeout(resolve,150));
    const remaining=deadline-Date.now();
    if(remaining<=0)throw error;
    console.log("ES_CATALOG_RETRY",JSON.stringify({catalog:easySportsCatalogTag(item),reason:kind}));
    return getJsonRaw(item.url,remaining);
  }
}
function providerCatalog(item) {
  const cached=providerCatalogCache.get(item.url), now=Date.now();
  if(cached && cached.expires>now)return Promise.resolve(cached.value);
  if(providerCatalogInFlight.has(item.url))return providerCatalogInFlight.get(item.url);
  if(item.source==="es"){
    const failure=easySportsCatalogFailures.get(item.url);
    if(failure?.until>now){
      if(cached&&cached.staleUntil>now)return Promise.resolve(cached.value);
      return Promise.reject(new Error("EasySports catalog retry deferred"));
    }
  }
  const started=Date.now();
  const stats=catalogPerformance.sources[item.source] ||= {requests:0,failures:0,lastMs:null,staleHits:0};
  stats.requests++;
  const work=Promise.resolve().then(()=>item.source==="hf"?getJson(item.url):item.source==="es"?fetchEasySportsCatalog(item):getJsonRaw(item.url,6500))
    .then(value=>{
      if(!Array.isArray(value?.metas))throw new Error("Invalid provider catalog");
      if(item.source==="es")easySportsCatalogFailures.delete(item.url);
      providerCatalogCache.delete(item.url);
      providerCatalogCache.set(item.url,{value,expires:Date.now()+60*1000,staleUntil:Date.now()+20*60*1000});
      while(providerCatalogCache.size>48)providerCatalogCache.delete(providerCatalogCache.keys().next().value);
      return value;
    }).catch(error=>{
      stats.failures++;
      if(item.source==="es"){
        const reason=easySportsFailureKind(error);
        const delay=Math.max(reason==="HTTP_429"?60000:30000,error?.retryAfterMs||0);
        rememberBounded(easySportsCatalogFailures,item.url,{until:Date.now()+delay},96);
        console.warn("ES_CATALOG_ERROR",JSON.stringify({catalog:easySportsCatalogTag(item),reason,ms:Date.now()-started,retryAfterMs:delay,stale:!!(cached&&cached.staleUntil>Date.now())}));
      }
      if(cached&&cached.staleUntil>Date.now()){
        stats.staleHits++;
        return cached.value;
      }
      throw error;
    }).finally(()=>{
      stats.lastMs=Date.now()-started;
      providerCatalogInFlight.delete(item.url);
    });
  providerCatalogInFlight.set(item.url,work);
  return work;
}

async function collectCatalogResponses(existing, discover, fetchCatalog) {
  const first=Promise.allSettled(existing.map(fetchCatalog));
  const second=Promise.resolve().then(discover).then(async catalogs=>({
    catalogs, results:await Promise.allSettled(catalogs.map(fetchCatalog))
  }));
  const [a,b]=await Promise.all([first,second]);
  return {catalogs:[...existing,...b.catalogs],results:[...a,...b.results]};
}

function sportCategory(value) {
  const t=sportText(value);
  if(/\b(?:table tennis|ping pong|padel|badminton|esports|virtual tennis)\b/.test(t))return "";
  if(/\b(?:tennis|atp|wta|itf|challenger tour|davis cup|billie jean king cup|wimbledon|roland garros|australian open|us open tennis)\b/.test(t))return "tennis";
  if(/\b(?:motorsport|motor sports?|motorsports|motor racing|formula [123e]|f1|f2|f3|motogp|moto gp|moto[23]|superbike|wsbk|nascar|indycar|indy car|wrc|rally|world endurance|wec|imsa|motocross|supercross|dtm|supercars|motorcycle racing)\b/.test(t))return "motors";
  if(isFootballSport(value))return "football";
  return "";
}
function classifySportMeta(meta,catalog) {
  const values=[meta.sport,meta.sportName,meta.genre,meta.genres,meta.category,meta.categories,meta.league,meta.competition,String(meta.id||"").split(":")[0],meta.name,meta.title];
  const strong=sportText(values);
  if(/\b(?:table tennis|ping pong|padel|badminton|esports|virtual tennis)\b/.test(strong))return "";
  const direct=values.map(sportCategory).filter(Boolean);
  if(direct.includes("tennis"))return "tennis";
  if(direct.includes("motors"))return "motors";
  if(direct.includes("football"))return "football";
  if(isOtherSport(strong))return "";
  return catalog.sport||sportCategory(meta.description);
}
function sportCatalogOptions(manifest,base,source,sport) {
  const options=[];
  for(const catalog of manifest?.catalogs||[]){
    if(!catalog?.id||!catalog.type)continue;
    const extras=Array.isArray(catalog.extra)?catalog.extra:[];
    const genre=extras.find(x=>x.name==="genre");
    const required=[...extras.filter(x=>x.isRequired).map(x=>x.name),...(catalog.extraRequired||[])];
    if(required.some(x=>x!=="genre"))continue;
    const label=[catalog.id,catalog.name,catalog.type],own=sportCategory(label);
    const matches=(Array.isArray(genre?.options)?genre.options:[]).filter(x=>sportCategory(x)===sport);
    const root=base+"/catalog/"+encodeURIComponent(catalog.type)+"/"+encodeURIComponent(catalog.id);
    for(const option of matches)options.push({source,type:catalog.type,sport,url:root+"/genre="+encodeURIComponent(option)+".json"});
    if(!matches.length&&!required.includes("genre")&&own===sport)options.push({source,type:catalog.type,sport,url:root+".json"});
    if(!matches.length&&!required.includes("genre")&&!own&&!isOtherSport(label)&&/\b(?:live|today|sport|sports|events|upcoming)\b/.test(sportText(label)))
      options.push({source,type:catalog.type,sport:null,url:root+".json"});
  }
  const dedicated=options.filter(x=>x.sport===sport);
  return [...new Map((dedicated.length?dedicated:options).map(x=>[x.url,x])).values()].slice(0,12);
}
const extraManifestCache=new Map(),extraManifestPending=new Map();
async function sportManifest(source,base) {
  const cacheKey=source==="es"?base:source;
  const cached=extraManifestCache.get(cacheKey);
  if(cached&&cached.expires>Date.now())return cached.value;
  if(extraManifestPending.has(cacheKey))return extraManifestPending.get(cacheKey);
  const work=getJsonRaw(base+"/manifest.json",5000).then(value=>{
    rememberBounded(extraManifestCache,cacheKey,{value,expires:Date.now()+30*60*1000},40);return value;
  }).catch(()=>cached?.value||null).finally(()=>extraManifestPending.delete(cacheKey));
  extraManifestPending.set(cacheKey,work);return work;
}
async function discoverSportCatalogs(sport) {
  const inputs=[["sv",STREMVERSE],["hf",HIGHFLY],["es",easySportsBase()]].filter(x=>x[1]&&sourceEnabled(x[0]));
  const groups=await Promise.all(inputs.map(async ([source,base])=>sportCatalogOptions(await sportManifest(source,base),base,source,sport)));
  return groups.flat();
}
function sportEventKey(event) {
  if(event.sport==="football")return eventKey(event.name);
  const sides=getMatchSides(event.name);
  const title=sides.length===2?sides.map(sportText).sort().join("|"):sportText(event.name);
  const day=Number.isFinite(event.timing?.start)?dayKey(event.timing.start):"undated";
  // Include competition and kickoff for new sports to avoid collapsing different matches or sessions.
  const kickoff=event.timing?.precise?Math.floor(event.timing.start/60000):"";
  return title?event.sport+":"+day+":"+sportText(event.competition)+":"+kickoff+":"+title:"";
}

async function getProviderEvents(sport = "football") {

  const started=Date.now();
  // EasySports catalog requests begin as soon as discovery finishes, not after
  // StremVerse and Highfly have returned. Keep deterministic source order.
  const existing=(sport==="football"?PROVIDER_CATALOGS:PROVIDER_CATALOGS.filter(item=>item.source==="hf"&&/sports_(?:live|today)\.json$/.test(item.url))).filter(item=>sourceEnabled(item.source));
  const discover=sport==="football"?(sourceEnabled("es")?getEasySportsCatalogs:async()=>[]):()=>discoverSportCatalogs(sport);
  const {catalogs,results}=await collectCatalogResponses(existing,discover,providerCatalog);
  // Auxiliary artwork discovery must not compete with the initial main catalog fetch.
  if(sport==="football"&&sourceEnabled("es")){
    const base=easySportsBase();
    if(base)setImmediate(()=>{void refreshEasySportsHeroIndex(base).catch(()=>{});});
  }
  catalogPerformance.refreshes++;
  catalogPerformance.lastRefreshMs=Date.now()-started;


  // An outage in every provider must not replace an existing catalog with an empty one.
  if (!results.some(result => result.status === "fulfilled")) {
    throw new Error("All provider catalogs unavailable");
  }


  const events = [];
  const eventIndex=new Map();
  const counts={};

  results.forEach(
    (result, index) => {

      if (
        result.status !==
        "fulfilled"
      ) {

        console.error(
          "Provider error:",
          catalogs[index].source
        );

        return;
      }


      const source =
        catalogs[index].source;
      counts[source]=(counts[source]||0)+result.value.metas.length;

      for (
  const meta of
  result.value.metas || []
) {

  if (!meta?.id) {
    continue;
  }
  if(sport==="football"){
    if(source==="es"&&!easySportsFootballMeta(meta,catalogs[index]))continue;
  }else if(classifySportMeta(meta,catalogs[index])!==sport)continue;


  const providerKey =
    `${source}:${meta.id}`;


  const alreadyExists=eventIndex.get(providerKey);


  if (alreadyExists) {
    preferArtwork(alreadyExists, pickArtwork(meta, source));
    if (!alreadyExists.competition) alreadyExists.competition = competitionLabel(meta);
    if(sport==='football') alreadyExists.heroCompetitionIds=mergeHeroCompetitionIds(alreadyExists.heroCompetitionIds,heroCompetitionCandidates(meta));
    const timing = {...matchTiming(meta, source), sport};
    if (timing.finished || (!alreadyExists.timing.finished && (alreadyExists.timing.start === null || (!alreadyExists.timing.precise && timing.precise)))) alreadyExists.timing = timing;
    continue;
  }


  const event={

    source,
    sport,

    providerId:
      String(meta.id),

    ...(source === "es" || sport !== "football" ? { providerType: sport==="football"?(meta.type||catalogs[index].type):(catalogs[index].type || meta.type || (source==="sv"?"tv":"sport")) } : {}),

    name: meta.name || meta.title || "",
    competition: competitionLabel(meta) || (sport!=="football" && String(meta.name||meta.title||"").includes(":") ? String(meta.name||meta.title).split(":")[0].trim() : ""),
    timing: {...matchTiming(meta, source), sport},
    heroCompetitionIds: sport==="football"?heroCompetitionCandidates(meta):[],

    ...pickArtwork(meta, source),

    description:
      meta.description ||
      "",

    releaseInfo:
      meta.releaseInfo ||
      ""
  };
  events.push(event);
  eventIndex.set(providerKey,event);
}
    }
  );


  catalogPerformance.lastCounts=counts;
  // Degraded responses are usable, but should be retried before the normal TTL.
  // An expired endpoint cache means the result came from its bounded stale fallback.
  if(sport==="football"){
    const degraded=results.some((result,i)=>result.status!=="fulfilled"||!(providerCatalogCache.get(catalogs[i].url)?.expires>Date.now()))
      || (sourceEnabled("es")&&!!easySportsBase()&&!catalogs.some(c=>c.source==="es"));
    Object.defineProperty(events,"degraded",{value:degraded});
  }
  return events;
}


/* =========================================================
   FILTRO + DEDUPLICAZIONE
========================================================= */

function wantedProviderEvent(event) {
  return !!event?.name && (event.sport==='tennis'||event.sport==='motors'||wantedEvent(event.name)) && timeVisible(event.timing);
}

function isSecondTeamMatch(value = "") {
  return /\b(?:juventus|milan|inter|roma|bayern|barcelona|real madrid|atletico)\s+(?:ii|iii|b|u23)\b/i.test(value);
}


function getInterestingTeams(name = "") {

  const parts =
    name
      .split(/\bvs\b|\bv\b| - /i)
      .map(x => x.trim())
      .filter(Boolean);


  const found = [];


  const canonicalMap = {

    // ITALIA
    "internazionale": "inter",
    "inter milan": "inter",
    "inter milano": "inter",

    "ac milan": "milan",

    "as roma": "roma",

    "ss lazio": "lazio",


    // GERMANIA
    "bayern munich": "bayern",
    "bayern munchen": "bayern",


    // FRANCIA
    "paris saint germain": "psg",
    "paris saint-germain": "psg",


    // SPAGNA
    "fc barcelona": "barcelona",

    
    // INGHILTERRA
    "manchester utd": "manchester united",
    "man united": "manchester united"

  };


  for (const part of parts) {

    const n =
      normalize(part);


    let canonical = null;


    // prima controllo alias precisi

    for (
      const key of Object.keys(canonicalMap)
    ) {

      if (
        n.includes(
          normalize(key)
        )
      ) {

        canonical =
          canonicalMap[key];

        break;
      }
    }


    // poi controllo squadre normali

    if (!canonical) {

      for (
        const team of wantedTeams
      ) {

        const t =
          normalize(team);


        if (
          n === t ||
          n.includes(t)
        ) {

          canonical = t;
          break;
        }
      }
    }


    if (canonical) {

      found.push(canonical);

    }

  }


  return [
    ...new Set(found)
  ].sort();

}


function legacyEventKey(name = "") {
  const teams = getInterestingTeams(name);
  if (!teams.length) return "";
  const sides = getMatchSides(name);
  if (sides.length === 2 && sides.some(isReserveTeamSide)) {
    return "reserve:" + sides.map(normalize).sort().join("|");
  }
  return teams.map(t => normalize(t)).sort().join("|");
}

function eventKey(name = "") {
  // Parse the opponents before canonicalizing; competition prefixes and
  // country flags are not teams. Include both opponents, even if only one
  // is in wantedTeams, so unrelated fixtures cannot share a one-team key.
  const sides = getMatchSides(cleanPosterText(name));
  if (sides.length === 2) {
    if (sides.some(isReserveTeamSide)) {
      return "reserve:" + sides.map(normalize).sort().join("|");
    }
    const keys = sides.map(side => {
      const key = openFootballTeamKey(side);
      return ({"juve":"juventus","manchester utd":"manchester united"})[key] || key;
    });
    if (keys.every(Boolean) && keys[0] !== keys[1]) return keys.sort().join("|");
  }
  // Keep the existing fallback for uncommon unstructured provider titles,
  // but remove the competition heading first.
  return legacyEventKey(cleanPosterText(name).split(":").pop());
}


async function getCatalogEvents(sport = 'football') {
  if(sport==='football')void refreshHeroCalendar().catch(()=>{});

  const all =
    await getProviderEvents(sport);


  const filtered =
    all.filter(wantedProviderEvent);


  /*
    Raggruppiamo lo stesso evento proveniente
    dai due provider in una sola card.
  */

  const map = new Map();


  for (const event of filtered) {

    const key =
      sportEventKey(event);


    if (!key) {
      continue;
    }


    if (!map.has(key)) {

      map.set(key, {

        key,
        sport,

        name:
          event.name,

        poster: event.poster,
        posterShape: event.posterShape,
        posterRank: event.posterRank,
        landscapePoster: event.landscapePoster,
        landscapeRank: event.landscapeRank,
        competition: event.competition,
        heroCompetitionIds: event.heroCompetitionIds || [],
        timings: [],
        fixtureEvidence: [],
        legacyKeys: [],

        description:
          event.description,

        releaseInfo:
          event.releaseInfo,

        providers: []
      });
    }


    const item =
      map.get(key);


    preferArtwork(item, event);
    if (!item.competition && event.competition) item.competition = event.competition;
    item.heroCompetitionIds=mergeHeroCompetitionIds(item.heroCompetitionIds,event.heroCompetitionIds);
    item.timings.push(event.timing);
    if(sport==='football'){
      const legacy=legacyEventKey(event.name);
      if(legacy&&!item.legacyKeys.includes(legacy))item.legacyKeys.push(legacy);
      const sides=getMatchSides(cleanPosterText(event.name)).map(openFootballTeamKey);
      if(sides.length===2&&sides[0]&&sides[1]&&sides[0]!==sides[1])item.fixtureEvidence.push({source:event.source,league:heroCompetitionId(event.competition),home:sides[0],away:sides[1]});
    }


    item.providers.push({

      source:
        event.source,

      id:
        event.providerId,

      ...(event.providerType ? { type: event.providerType } : {})
    });
  }


  const events=Array.from(map.values());
  if(all.degraded)Object.defineProperty(events,"degraded",{value:true});
  return events;
}


/* =========================================================
   CACHE CATALOGO
========================================================= */

let catalogCache = {
  expires: 0,
  staleUntil: 0,
  initialized: false,
  events: []
};

let catalogRefreshPromise = null;

// Keep the same five-minute fresh cache as the original addon.
const CACHE_MS = 5 * 60 * 1000;
const STALE_MS = 20 * 60 * 1000;
const RETRY_MS = 30 * 1000;

const sportCaches=new Map(),sportRefreshes=new Map();
// Refresh only recently requested, authenticated profiles. No external keepalive.
const activeCatalogProfiles=new Map();
const PROFILE_IDLE_MS=15*60*1000;
function warmActiveProfile(entry){
  if(!accessUser(entry.uid)?.active||Date.now()-entry.lastSeen>PROFILE_IDLE_MS)return;
  if(Date.now()-entry.lastWarm<30*1000)return;
  entry.lastWarm=Date.now();
  scope.run(entry.profile,()=>{
    const sports=[...(entry.catalogs.includes("football")?["football"]:[]),
      ...(entry.catalogs.includes("sport")?["motors","tennis"]:[])];
    for(const sport of sports)getSportCatalog(sport).catch(()=>{});
  });
}
function noteActiveProfile(req,config,profile){
  const key=req.accessUid+":"+profile.key;
  const old=activeCatalogProfiles.get(key);
  const entry={uid:req.accessUid,profile,catalogs:config.catalogs.slice(),
    lastSeen:Date.now(),lastWarm:old?.lastWarm||0};
  rememberBounded(activeCatalogProfiles,key,entry,12);
  if(req.path==="/manifest.json")setImmediate(()=>warmActiveProfile(entry));
}
const activeCatalogTimer=setInterval(()=>{
  for(const [key,entry] of activeCatalogProfiles){
    if(Date.now()-entry.lastSeen>PROFILE_IDLE_MS||!accessUser(entry.uid)?.active){
      activeCatalogProfiles.delete(key);continue;
    }
    warmActiveProfile(entry);
  }
},30*1000);
activeCatalogTimer.unref();
// Share the startup football cache only with a strictly equivalent provider
// configuration. Distinct proxy credentials or selected sources stay isolated.
function legacyFootballProfileMatches(profile){
  return !!profile&&!!legacyEasySportsBase()&&profile.base===legacyEasySportsBase()
    &&Array.isArray(profile.sources)&&profile.sources.length===3
    &&["sv","es","hf"].every(source=>profile.sources.includes(source));
}
function catalogFreshMs(events){return events.degraded?RETRY_MS:CACHE_MS;}
async function getSportCatalog(sport) {
  const profile=scope.getStore();
  if(sport==="football"&&!profile)return getCachedCatalog();
  if(sport==="football"&&legacyFootballProfileMatches(profile))return scope.run(undefined,()=>getCachedCatalog());
  const cacheKey=profileKey()+":"+sport;
  const now=Date.now(), cached=sportCaches.get(cacheKey);
  if(cached&&cached.expires>now)return currentCatalog(cached.events);
  if(!sportRefreshes.has(cacheKey)){
    const work=getCatalogEvents(sport).then(events=>{
      rememberBounded(sportCaches,cacheKey,{events,expires:Date.now()+catalogFreshMs(events),staleUntil:Date.now()+STALE_MS},36);return events;
    }).catch(error=>{
      if(cached&&cached.staleUntil>Date.now())cached.expires=Math.min(Date.now()+RETRY_MS,cached.staleUntil);
      throw error;
    }).finally(()=>sportRefreshes.delete(cacheKey));
    sportRefreshes.set(cacheKey,work);
  }
  if(cached&&cached.staleUntil>now){sportRefreshes.get(cacheKey).catch(()=>{});return currentCatalog(cached.events);}
  return currentCatalog(await sportRefreshes.get(cacheKey));
}
function currentCatalog(events) {
  const now = Date.now();
  return events.filter(event => event.timings.some(timing => timeVisible(timing, now)));
}

async function getCachedCatalog() {
  if(scope.getStore())return getSportCatalog("football");
  const now = Date.now();

  if (catalogCache.initialized && catalogCache.expires > now) {
    return currentCatalog(catalogCache.events);
  }

  // Share provider requests between concurrent Stremio catalog requests.
  if (!catalogRefreshPromise) {
    catalogRefreshPromise = getCatalogEvents()
      .then(events => {
        const updated = Date.now();
        catalogCache = {
          expires: updated + catalogFreshMs(events),
          staleUntil: updated + STALE_MS,
          initialized: true,
          events
        };
        console.log("[dado-perf] football cache refresh events="+events.length+" degraded="+!!events.degraded);
        return events;
      })
      .catch(error => {
        console.error("Catalog refresh failed:", error);
        if (catalogCache.initialized) {
          catalogCache.expires = Math.min(
            Date.now() + RETRY_MS,
            catalogCache.staleUntil
          );
        }
        throw error;
      })
      .finally(() => {
        catalogRefreshPromise = null;
      });
  }

  // Show recent cached events immediately while checking fresh provider data.
  // Never keep older live events past the bounded stale cache interval.
  if (catalogCache.initialized && catalogCache.staleUntil > now) {
    catalogRefreshPromise.catch(() => {});
    return currentCatalog(catalogCache.events);
  }

  return currentCatalog(await catalogRefreshPromise);
}


/* =========================================================
   ID NOSTRI
========================================================= */

function encodeEventId(key) {

  return Buffer
    .from(key, "utf8")
    .toString("base64url");
}


function decodeEventId(id) {

  try {

    return Buffer
      .from(id, "base64url")
      .toString("utf8");

  } catch {

    return "";
  }
}


/* =========================================================
   META CATALOGO
========================================================= */

// Stremio Discover uses a uniform portrait grid even for landscape metadata.
// Serve a real portrait JPEG with the complete fallback artwork centered inside.
const ARTWORK_ORIGIN = "https://dado-live-tv.onrender.com";
const artworkRefs = new Map();
const artworkCache = new Map();
const artworkInFlight = new Map();
const artworkQueue = [];
let artworkActive = 0;
const ARTWORK_BYTES_MAX = 5 * 1024 * 1024;

function rememberBounded(map, key, value, max) {
  map.delete(key);
  map.set(key, value);
  while (map.size > max) map.delete(map.keys().next().value);
}

function pickDisplayTiming(event, now = Date.now()) {
  const timings = (event.timings || (event.timing ? [event.timing] : []))
    .filter(t => t && timeVisible(t, now) && Number.isFinite(t.start));
  // Prefer a known kickoff over a date-only record. Use the nearest valid event.
  return timings.slice().sort((a,b) =>
    Number(b.precise) - Number(a.precise) ||
    Math.abs(a.start-now) - Math.abs(b.start-now))[0] || null;
}

function artworkId(event, version = "v6") {
  let identity = event.key + "\n" + event.poster;
  if (version !== "v1") identity += "\n" + event.name + "\n" + (event.competition || "");
  if (["v3","v4","v5","v6"].includes(version)) {
    const t = pickDisplayTiming(event);
    identity += "\n"+version+"\n" + (t?.start ?? "") + "\n" + (t?.precise ? "1" : "0");
  }
  return crypto.createHash("sha256").update(identity).digest("hex");
}

function artworkReference(event) {
  return { url: event.poster, name: event.name || "", competition: event.competition || "",
    timing: pickDisplayTiming(event), sport:event.sport||"football" };
}

function artworkForMeta(event) {
  if (!event.poster) return undefined;
  // Preserve original StremVerse portrait artwork; adapt all fallback artwork.
  if (event.posterRank === 0 && event.posterShape === "poster") return event.poster;
  const id = artworkId(event);
  rememberBounded(artworkRefs, id, artworkReference(event), 1000);
  return ARTWORK_ORIGIN + "/artwork/v6/" + id + ".jpg";
}

function publicArtworkIP(ip) {
  if (isIP(ip) !== 4) return false;
  const [a,b,c] = ip.split(".").map(Number);
  return !(a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) || (a === 192 && (b === 168 || b === 0 ||
      (b === 88 && c === 99))) || (a === 198 && (b === 18 || b === 19 ||
      (b === 51 && c === 100))) || (a === 203 && b === 0 && c === 113));
}

// The route only accepts opaque IDs registered by the catalog, not user URLs.
// Still validate each redirect and pin DNS to a public IPv4 address.
async function downloadArtwork(value, redirects = 0) {
  if (redirects > 3) throw new Error("Too many redirects");
  const url = new URL(value);
  if (!["https:", "http:"].includes(url.protocol) || url.username || url.password ||
      (url.port && url.port !== (url.protocol === "https:" ? "443" : "80"))) {
    throw new Error("Unsupported artwork URL");
  }
  const resolver = new Resolver({ timeout: 2000, tries: 1 });
  const addresses = isIP(url.hostname) ? [url.hostname] : await resolver.resolve4(url.hostname);
  if (!addresses.length || addresses.some(ip => !publicArtworkIP(ip))) {
    throw new Error("Unsafe artwork address");
  }
  const address = addresses[0];
  const result = await new Promise((resolve, reject) => {
    const transport = url.protocol === "https:" ? https : http;
    let timer;
    const request = transport.get(url, {
      agent: false,
      family: 4,
      autoSelectFamily: false,
      lookup: (_name, opts, callback) => {
        if (opts.all) callback(null, [{ address, family: 4 }]);
        else callback(null, address, 4);
      },
      headers: { "User-Agent": "Stremio-LIVE/3.0", Accept: "image/*" }
    }, response => {
      const status = response.statusCode || 0;
      if ([301,302,303,307,308].includes(status) && response.headers.location) {
        resolve({ redirect: new URL(response.headers.location, url).href });
        response.destroy();
        return;
      }
      if (status !== 200 || Number(response.headers["content-length"] || 0) > ARTWORK_BYTES_MAX) {
        response.destroy();
        reject(new Error("Artwork unavailable"));
        return;
      }
      const type = String(response.headers["content-type"] || "").toLowerCase();
      if (type && !type.startsWith("image/") && !type.startsWith("application/octet-stream")) {
        response.destroy();
        reject(new Error("Not an image"));
        return;
      }
      let size = 0;
      const chunks = [];
      response.on("data", chunk => {
        size += chunk.length;
        if (size > ARTWORK_BYTES_MAX) {
          request.destroy(new Error("Artwork too large"));
          return;
        }
        chunks.push(chunk);
      });
      response.on("error", reject);
      response.on("end", () => resolve({ buffer: Buffer.concat(chunks) }));
    });
    timer = setTimeout(() => request.destroy(new Error("Artwork timeout")), 7000);
    request.on("error", reject);
    request.on("close", () => clearTimeout(timer));
  });
  return result.redirect ? downloadArtwork(result.redirect, redirects + 1) : result.buffer;
}

function drainArtworkQueue() {
  while (artworkActive < 5 && artworkQueue.length) {
    const { task, resolve, reject } = artworkQueue.shift();
    artworkActive++;
    Promise.resolve().then(task).then(resolve, reject).finally(() => {
      artworkActive--;
      drainArtworkQueue();
    });
  }
}

function scheduleArtwork(task) {
  return new Promise((resolve, reject) => {
    if (artworkQueue.length >= 96) return reject(new Error("Artwork queue full"));
    artworkQueue.push({ task, resolve, reject });
    drainArtworkQueue();
  });
}

function xmlText(value) {
  return String(value || "").replace(/[\x00-\x1f\x7f]/g, " ")
    .replace(/[&<>"']/g, char => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&apos;"}[char]));
}

// Limit each line by approximate glyph width and split very long words.
function posterLines(value, maxChars, maxLines) {
  const words = String(value || "").replace(/\s+/g, " ").trim().slice(0, 180).split(" ").filter(Boolean);
  const chunks = words.flatMap(word => Array.from(word).length > maxChars
    ? Array.from(word).reduce((acc, ch, i) => {
        if (i % maxChars === 0) acc.push("");
        acc[acc.length - 1] += ch;
        return acc;
      }, [])
    : [word]);
  const lines = [];
  for (const word of chunks) {
    const last = lines[lines.length - 1];
    if (last && Array.from(last + " " + word).length <= maxChars) lines[lines.length - 1] += " " + word;
    else lines.push(word);
  }
  if (lines.length > maxLines) {
    lines.length = maxLines;
    lines[maxLines - 1] = Array.from(lines[maxLines - 1]).slice(0, maxChars - 1).join("") + "…";
  }
  return lines;
}

function cleanPosterText(value = "") {
  return String(value || "").normalize("NFKC")
    .replace(/[\u{1F1E6}-\u{1F1FF}\u{E0000}-\u{E007F}]/gu, "")
    .replace(/\p{Extended_Pictographic}|\p{Emoji_Modifier}/gu, "")
    .replace(/[\uFE0E\uFE0F\u200D\u200B\u200C\u2060\u20E3\uFEFF]/gu, "")
    .replace(/\s+/g," ").trim();
}

const posterDateFormat = new Intl.DateTimeFormat("it-IT", {
  timeZone: MATCH_ZONE, day:"2-digit", month:"short",
  hour:"2-digit", minute:"2-digit", hourCycle:"h23"
});
function formatPosterDateTime(timing) {
  if (!timing || !Number.isFinite(timing.start)) return "";
  const parts = Object.fromEntries(posterDateFormat.formatToParts(timing.start)
    .filter(p => p.type !== "literal").map(p => [p.type,p.value]));
  const date = parts.day + " " + parts.month.replace(/\./g,"");
  return timing.precise ? date + " · " + parts.hour + ":" + parts.minute : date;
}

// Competition marks: known league IDs only; never use an arbitrary URL from metadata.
function competitionLogoId(value) {
  const label=cleanPosterText(value).normalize("NFD").replace(/[\u0300-\u036f]/g,"")
    .toLowerCase().replace(/[^a-z0-9]+/g," ").trim();
  const rules=[
    [/\b(?:uefa champions league|champions league|ucl)\b/,2],
    [/\b(?:uefa europa league|europa league)\b/,3],
    [/\b(?:uefa conference league|europa conference league|conference league)\b/,848],
    [/\b(?:italy|italia|italian) (?:serie b)\b|^serie b(?:kt)?$/,136],
    [/\b(?:italy|italia|italian) (?:serie a)\b|^serie a$/,135],
    [/\b(?:coppa italia|italy cup)\b/,137],
    [/\b(?:english premier league|england premier league)\b|^premier league$/,39],
    [/\b(?:la liga|laliga|primera division spain)\b/,140],
    [/\b(?:bundesliga)\b(?! 2)/,78],
    [/\b(?:ligue 1)\b/,61],
    [/\b(?:eredivisie)\b/,88],
    [/\b(?:liga portugal|primeira liga)\b/,94],
    [/\b(?:fifa world cup|mondiali di calcio)\b/,1],
    [/\b(?:uefa nations league)\b/,5],
    [/\b(?:copa america)\b/,9],
    [/\b(?:copa libertadores)\b/,13],
    [/\b(?:copa sudamericana)\b/,11]
  ];
  if (/\b(?:women|femminile|youth|under|qualif|qualification|qualifiers|friendly|amichevole|2 bundesliga|bundesliga 2)\b/.test(label)) return null;
  return rules.find(([pattern])=>pattern.test(label))?.[1] || null;
}
const competitionLogoCache=new Map();
const competitionLogoInFlight=new Map();
// Preserve the source PNG alpha and all white/coloured details.
 // Only brighten the dark navy artwork of the Champions League mark for dark posters.
function adaptCompetitionContrast(data, id) {
  if (id !== 2) return data;
  let transparent = false;
  for (let i=3;i<data.length;i+=4) if (data[i]<32) {transparent=true;break;}
  if(!transparent)return data;
  for(let i=0;i<data.length;i+=4){
    if(!data[i+3])continue;
    const r=data[i],g=data[i+1],b=data[i+2];
    const light=.2126*r+.7152*g+.0722*b;
    if(light>=155 || b+8<r || b+8<g)continue;
    // A pale silver-blue preserves contrast with white details and leaves alpha intact.
    const mix=Math.min(1,Math.max(0,(155-light)/80));
    data[i]=Math.round(r+(212-r)*mix);
    data[i+1]=Math.round(g+(224-g)*mix);
    data[i+2]=Math.round(b+(248-b)*mix);
  }
  return data;
}
async function transparentCompetitionLogo(input,id) {
  const raw=await sharp(input,{limitInputPixels:4000000}).rotate()
    .ensureAlpha().raw().toBuffer({resolveWithObject:true});
  const data=adaptCompetitionContrast(raw.data,id);
  return sharp(data,{raw:{width:raw.info.width,height:raw.info.height,channels:4}})
    .resize(88,88,{fit:"contain",background:{r:0,g:0,b:0,alpha:0}})
    .png().toBuffer();
}

async function loadCompetitionLogo(id) {
  if(!id)return null;
  const cached=competitionLogoCache.get(id);
  if(cached && cached.expires>Date.now())return cached.buffer;
  if(competitionLogoInFlight.has(id))return competitionLogoInFlight.get(id);
  const work=(async()=>{
    try {
      const input=await downloadArtwork("https://media.api-sports.io/football/leagues/"+id+".png");
      const buffer=await transparentCompetitionLogo(input,id);
      rememberBounded(competitionLogoCache,id,{buffer,expires:Date.now()+24*60*60*1000},40);
      return buffer;
    }catch{
      rememberBounded(competitionLogoCache,id,{buffer:null,expires:Date.now()+5*60*1000},40);
      return null;
    }
  })().finally(()=>competitionLogoInFlight.delete(id));
  competitionLogoInFlight.set(id,work);
  return work;
}

function footerGeometry(topCount, bottomCount) {
  const lineHeight=38, gap=50, center=598;
  const span=(topCount-1)*lineHeight+2*gap+(bottomCount-1)*lineHeight;
  const topStart=center-span/2;
  return {topStart, vsY:topStart+(topCount-1)*lineHeight+gap,
    bottomStart:topStart+(topCount-1)*lineHeight+2*gap,lineHeight};
}

function portraitOverlay(source, hasLogo = false, version = "v6") {
  const competition = posterLines(cleanPosterText(source.competition) || (source.sport==="tennis"?"TENNIS":source.sport==="motors"?"MOTORI":"CALCIO"), hasLogo ? 20 : 24, 2);
  const sides = getMatchSides(cleanPosterText(source.name)).map(cleanPosterText).filter(Boolean);
  const dateLabel = formatPosterDateTime(source.timing);
  const textLine = (value,y,fontSize,color,weight=700,x=240,maxWidth=428) => {
    const count = Array.from(value).reduce((n,c)=>n+(/[MW@%]/i.test(c)?0.92:/[ilI1.,' ]/.test(c)?0.32:0.68),0);
    const size = Math.min(fontSize,Math.floor(maxWidth/Math.max(count,1)));
    return '<text x="'+x+'" y="'+y+'" font-family="DejaVu Sans, sans-serif" font-size="'+size+
      '" font-weight="'+weight+'" fill="'+color+'" text-anchor="middle">'+xmlText(value)+'</text>';
  };
  const teamLines = sides.length===2?sides.map(side=>posterLines(side,19,2)):[];
  let footer="";
  if(teamLines.length===2 && teamLines.every(lines=>lines.length)){
    const g=footerGeometry(teamLines[0].length,teamLines[1].length);
    footer+=teamLines[0].map((line,i)=>textLine(line,g.topStart+i*g.lineHeight,38,"#ffffff",800)).join("");
    const badgeTop=g.vsY-26;
    footer+='<rect x="207" y="'+badgeTop+'" width="66" height="34" rx="17" fill="#141d29" stroke="#e7ce8f" stroke-opacity=".8"/>';
    footer+=textLine("VS",g.vsY-3,18,"#e7ce8f",800);
    footer+=teamLines[1].map((line,i)=>textLine(line,g.bottomStart+i*g.lineHeight,38,"#ffffff",800)).join("");
  }else{
    const lines=posterLines(cleanPosterText(source.name),19,4);
    footer=lines.map((line,i)=>textLine(line,598-(lines.length-1)*19+i*38,38,"#ffffff",800)).join("");
  }
  const headerStart=competition.length===1?94:77;
  const headerX=hasLogo?286:240, headerWidth=hasLogo?300:428;
  return Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" width="480" height="720" viewBox="0 0 480 720">'+
    '<defs><linearGradient id="shade" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#090e17" stop-opacity=".88"/><stop offset=".5" stop-color="#101724" stop-opacity=".46"/><stop offset="1" stop-color="#090e17" stop-opacity=".94"/></linearGradient></defs>'+
    '<rect width="480" height="720" fill="url(#shade)"/>'+
    (hasLogo&&version==="v4"?'<rect x="22" y="46" width="104" height="104" rx="13" fill="#f3f5f8" opacity=".97"/>':'')+
    '<rect x="'+(headerX-37)+'" y="40" width="74" height="4" rx="2" fill="#e7ce8f"/>'+
    competition.map((line,i)=>textLine(line.toUpperCase(),headerStart+i*30,25,"#e7ce8f",700,headerX,headerWidth)).join("")+
    (dateLabel?textLine(dateLabel.toUpperCase(),148,23,"#f1f3f7",600,headerX,headerWidth):"")+
    '<rect x="34" y="171" width="412" height="2" rx="1" fill="#ffffff" opacity=".14"/>'+
    '<rect x="34" y="468" width="412" height="2" rx="1" fill="#ffffff" opacity=".14"/>'+
    footer+'</svg>');
}

async function composePortrait(input, source, version, logoPromise) {
  const options = { limitInputPixels: 16000000 };
  const background = await sharp(input, options).rotate()
    .resize(480, 720, { fit: "cover" }).blur(28).flatten({background:"#161920"}).png().toBuffer();
  const foreground = await sharp(input, options).rotate()
    .resize(448, 274, { fit: "inside" }).flatten({background:"#161920"}).png().toBuffer({resolveWithObject:true});
  const left = Math.floor((480 - foreground.info.width) / 2);
  const top = Math.floor(319 - foreground.info.height / 2);
  const logo=await logoPromise;
  return sharp(background).composite([
    { input: portraitOverlay(source,!!logo,version), top: 0, left: 0 },
    { input: foreground.data, top, left },
    ...(logo?[{input:logo,top:54,left:30}]:[])
  ]).jpeg({quality:86}).toBuffer();
}

async function renderPortrait(id, source, version) {
  const cached = artworkCache.get(id);
  if (cached && cached.expires > Date.now()) {
    catalogPerformance.artwork.hits++;
    rememberBounded(artworkCache, id, cached, 96);
    return cached.buffer;
  }
  if (artworkInFlight.has(id)) {catalogPerformance.artwork.shared++;return artworkInFlight.get(id);}
  catalogPerformance.artwork.misses++;
  const started=Date.now();
  const work = scheduleArtwork(async () => {
    const logoPromise=["v4","v5","v6"].includes(version)?loadCompetitionLogo(competitionLogoId(source.competition)):Promise.resolve(null);
    const input = await downloadArtwork(source.url);
    let buffer;
    if (["v2","v3","v4","v5","v6"].includes(version)) {
      try { buffer = await composePortrait(input, source, version, logoPromise); }
      catch { console.warn("Decorated portrait unavailable; using plain portrait"); }
    }
    if (!buffer) buffer = await sharp(input, { limitInputPixels: 16000000 })
      .rotate()
      .resize(480, 720, {
        fit: "contain",
        position: "centre",
        background: { r: 22, g: 25, b: 32, alpha: 1 }
      })
      .flatten({ background: "#161920" })
      .jpeg({ quality: 86 })
      .toBuffer();
    rememberBounded(artworkCache, id, { buffer, expires: Date.now() + 2 * 60 * 60 * 1000 }, 96);
    catalogPerformance.artwork.completed++;
    return buffer;
  }).catch(error=>{catalogPerformance.artwork.failed++;throw error;}).finally(() => {
    catalogPerformance.artwork.lastMs=Date.now()-started;
    artworkInFlight.delete(id);
  });
  artworkInFlight.set(id, work);
  return work;
}


/* Private access: invitation hashes in Render environment, no external database. */
const ACCESS_ORIGIN="https://dado-live-tv.onrender.com";
const accessActivity=new Map();
const accessStats=new Map();
const accessStartedAt=Date.now();
let adminVerifier=process.env.DADO_ADMIN_VERIFIER||"";
const renderAdminKey=process.env.DADO_RENDER_API_KEY||"";
const renderAdminService="srv-dbb1l5u1egvs73chon70";
let renderChangeBusy=false,renderChangePending=false;
const localLoginAttempts=new Map();
function accessHash(s){return crypto.createHash("sha256").update(s).digest("hex")}
function accessEqual(a,b){return typeof a==="string"&&typeof b==="string"&&crypto.timingSafeEqual(Buffer.from(accessHash(a)),Buffer.from(accessHash(b)))}
function validAccessId(id){return typeof id==="string"&&/^[a-z0-9_-]{1,40}$/.test(id)}
function loadAccessUsers(raw=process.env.DADO_ACCESS_USERS||"[]"){
  const registry=new Map();
  try{
    const entries=JSON.parse(raw);
    if(!Array.isArray(entries)||entries.length>100)return registry;
    for(const u of entries){
      if(!u||!validAccessId(u.id)||registry.has(u.id)||typeof u.hash!=="string"||!/^[a-f0-9]{64}$/.test(u.hash)||typeof u.name!=="string"||typeof u.active!=="boolean")return new Map();
      registry.set(u.id,{id:u.id,name:u.name,hash:u.hash,active:u.active,inviteUsedAt:u.inviteUsedAt===null?null:Number.isFinite(u.inviteUsedAt)&&u.inviteUsedAt>0?u.inviteUsedAt:1});
    }
  }catch{return new Map()}
  return registry;
}
const accessUsers=loadAccessUsers();
function accessReady(){return accessUsers.size>0&&!!encryptionKey()}
function accessUser(id){return validAccessId(id)?accessUsers.get(id)||null:null}
function accessTouch(id){accessActivity.set(id,Date.now())}
function accessCookie(req,name){
  const raw=(req.headers.cookie||"").split(";").map(x=>x.trim()).find(x=>x.startsWith(name+"="));
  if(!raw)return null;const value=raw.slice(name.length+1);if(!/^[A-Za-z0-9_-]{1,2200}$/.test(value))return null;
  const p=unseal(value);return p&&Number.isFinite(p.exp)&&p.exp>Date.now()?p:null;
}
function adminReady(){return /^[a-f0-9]{32}:[a-f0-9]{64}$/.test(adminVerifier)&&!!accessUser("owner")?.active;}
function verifyAdminPassword(password){
  if(!adminReady()||typeof password!=="string"||password.length<10||password.length>256)return false;
  const [salt,hash]=adminVerifier.split(":");
  const actual=crypto.scryptSync(password,Buffer.from(salt,"hex"),32,{N:16384,r:8,p:1});
  return crypto.timingSafeEqual(actual,Buffer.from(hash,"hex"));
}
function ownerSession(req){const p=accessCookie(req,"dado_admin");return adminReady()&&p?.kind==="admin-session-v2"&&accessEqual(p.verifier,accessHash(adminVerifier));}
function accessStat(id){if(!accessStats.has(id))accessStats.set(id,{requests:0,streams:0,lastEvent:null,sources:{sv:0,hf:0,es:0}});return accessStats.get(id)}
function recordAccess(req,id){accessTouch(id);if(req.method==="GET"&&/\/(?:manifest\.json|catalog\/|meta\/|stream\/)/.test(req.path)){const t=accessStat(id);t.requests++;if(/\/stream\//.test(req.path))t.streams++;}}
function recordStream(req,event,entries,config){if(!req.accessUid||!event)return;const t=accessStat(req.accessUid);t.lastEvent=String(event.name||"").slice(0,160);for(const key of ["sv","hf","es"])if(config.sources.includes(key)&&entries.some(e=>e.sourceRank===STREAM_SOURCE_RANK[key]&&(config.proxy==="all"||(config.proxy==="proxy")===e.proxy)))t.sources[key]++;}

function setAccessCookie(res,name,payload,seconds){res.cookie(name,seal({...payload,exp:Date.now()+seconds*1000}),{httpOnly:true,secure:true,sameSite:"strict",path:"/",maxAge:seconds*1000});}
function userSession(req){const p=accessCookie(req,"dado_user");return p?.kind==="user-session"&&validAccessId(p.uid)?p.uid:null;}
function privateEnvelope(token){
  if(typeof token!=="string"||!/^[A-Za-z0-9_-]{1,3500}$/.test(token))return null;
  const p=unseal(token);return p?.kind==="addon-v1"&&validAccessId(p.uid)&&p.config&&typeof p.config==="object"?p:null;
}
function accessPage(title,body,js=""){
  return '<!doctype html><html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'+title+' | Dado Live TV</title><style>:root{color-scheme:dark;font:16px system-ui;background:#11131b;color:#f1f2f6}body{margin:0;padding:24px 16px}main{max-width:580px;margin:auto}header{display:flex;align-items:center;gap:14px}header img{width:56px;border-radius:12px}h1{font-size:22px}p,small{color:#b5bac9}section{background:#20232e;border:1px solid #343747;border-radius:14px;padding:18px;margin:16px 0}input,button,a.action{box-sizing:border-box;font:inherit;padding:12px;border-radius:9px;border:1px solid #484d60;background:#2c303d;color:#fff}input{width:100%;margin:8px 0}button{cursor:pointer}button.primary{background:#29bc75;color:#082519;font-weight:700;width:100%}button:disabled{opacity:.45}a{color:#8dbbff}article{border-top:1px solid #484d60;padding:12px 0;display:grid;gap:8px}#status,#code{overflow-wrap:anywhere;white-space:pre-wrap}label{display:block;margin-top:8px}</style></head><body><main><header><img src="/logo.png" alt=""><h1>'+title+'</h1></header>'+body+'</main><script>'+js+'</script></body></html>';
}
const accessClient=String.raw`
const el=id=>document.getElementById(id);
async function post(url,data){const r=await fetch(url,{method:"POST",credentials:"same-origin",headers:{"Content-Type":"application/json"},body:JSON.stringify(data)});const d=await r.json();if(!r.ok)throw Error(d.error||"Operazione non riuscita");return d}
function showError(e){el("status").textContent=e.message}
`;
function loginPage(){
  return accessPage("Dado Live TV — Accesso riservato",'<section><p>Accesso esclusivamente con un codice di invito monouso.</p><form id="form"><label for="secret">Codice di invito personale</label><input id="secret" type="password" autocomplete="off" autocapitalize="none" spellcheck="false" required><button class="primary">Accedi</button></form><p id="status" role="status"></p><p>Richiedi un codice all’amministratore.</p><p><a href="/admin">Accesso amministratore</a></p></section>',accessClient+'el("form").onsubmit=async e=>{e.preventDefault();const b=e.target.querySelector("button");b.disabled=true;try{await post("/access/login",{secret:el("secret").value.trim()});location.replace("/configure")}catch(e){showError(e);b.disabled=false}}');
}
function adminLoginPage(){
 return accessPage("Dado Live TV — Admin",'<section><form id="form"><label for="secret">Password amministratore</label><input id="secret" type="password" autocomplete="current-password" required><button class="primary">Accedi</button></form><p id="status" role="status"></p><p><a href="/configure">Accesso con invito</a></p></section>',accessClient+'el("form").onsubmit=async e=>{e.preventDefault();const b=e.target.querySelector("button");b.disabled=true;try{await post("/admin/login",{secret:el("secret").value});location.replace("/admin")}catch(e){showError(e);b.disabled=false}}');
}
function accessFail(res){return res.status(503).json({error:"Servizio accessi non disponibile."})}
function accessDenied(res){return res.status(403).json({error:"Accesso privato: richiedi un invito."})}
function accessAsync(fn){return (req,res,next)=>Promise.resolve(fn(req,res,next)).catch(()=>{if(!res.headersSent)accessFail(res)})}
function sameOrigin(req){return req.get("Origin")===ACCESS_ORIGIN&&req.is("application/json")}
function loginAllowed(req){
 const key=req.ip||"unknown",now=Date.now(),previous=localLoginAttempts.get(key);
 if(localLoginAttempts.size>2000)for(const [k,v] of localLoginAttempts)if(v.until<=now)localLoginAttempts.delete(k);
 if(localLoginAttempts.size>5000&&!previous)return false;
 const state=previous&&previous.until>now?previous:{count:0,until:now+600000};state.count++;localLoginAttempts.set(key,state);return state.count<=20;
}
// Public entry points and image assets only. All other paths are denied by default.
app.use(accessAsync(async(req,res,next)=>{
  const path=req.path;
  if(((req.method==="GET"||req.method==="HEAD")&&(path==="/artwork/league-hero-mobile-v5/2.jpg"||path==="/artwork/league-hero-mobile-v1/140.jpg"||path==="/artwork/league-hero-mobile-v3/137.jpg"||/^\/artwork\/league-hero-mobile-v4\/(?:61|135|136)\.jpg$/.test(path)||/^\/artwork\/league-hero-mobile-v2\/\d{1,4}\.jpg$/.test(path)))||path==="/logo.png"||((req.method==="GET"||req.method==="HEAD")&&(path==="/artwork/hero-preview-v2.jpg"||path==="/artwork/hero-preview-v3.jpg"||path==="/artwork/hero-preview-v4.jpg"))||((req.method==="GET"||req.method==="HEAD")&&(/^\/artwork\/league-hero-v[12345]\/\d{1,4}\.jpg$/.test(path)||/^\/artwork\/league-hero-v6\/(?:2|15|137)\.jpg$/.test(path)))||/^\/artwork\/v[1-6]\/[a-f0-9]+\.jpg$/.test(path))return next();
  res.set("Cache-Control","no-store");res.set("Referrer-Policy","no-referrer");
  if(!accessReady())return accessFail(res);
  if(path==="/"&&req.method==="GET")return res.redirect("/configure");
  if(path==="/access/login"||path==="/access"||path==="/admin"||path==="/admin/login")return next();
  if(path.startsWith("/admin/")||path.startsWith("/debug/"))return ownerSession(req)?next():accessDenied(res);
  const m=path.match(/^\/c\/([A-Za-z0-9_-]{1,3500})(?:\/|$)/);
  if(m){
    const p=privateEnvelope(m[1]);if(!p)return accessDenied(res);
    const u=await accessUser(p.uid);if(!u?.active)return accessDenied(res);
    req.accessUid=u.id;req.accessConfig=p.config;recordAccess(req,u.id);
    if(path==="/c/"+m[1]+"/configure"&&req.method==="GET")setAccessCookie(res,"dado_user",{kind:"user-session",uid:u.id},30*86400);
    return next();
  }
  if(path==="/configure"||path==="/configure/save"){
    const uid=ownerSession(req)?"owner":userSession(req),u=uid?await accessUser(uid):null;
    if(!u?.active)return path==="/configure"&&req.method==="GET"?res.type("html").send(loginPage()):accessDenied(res);
    req.accessUid=u.id;await accessTouch(u.id);return next();
  }
  return accessDenied(res);
}));
app.get("/access",(req,res)=>res.redirect("/configure"));
app.post("/access/login",accessAsync(async(req,res)=>{
 if(!sameOrigin(req))return accessDenied(res);if(!loginAllowed(req))return res.status(429).json({error:"Troppi tentativi. Riprova tra 10 minuti."});
 const code=req.body?.secret;if(typeof code!=="string"||!/^[A-Za-z0-9_-]{32,128}$/.test(code))return res.status(401).json({error:"Codice non valido."});
 if(!managementReady())return accessFail(res);
 if(renderChangeBusy||renderChangePending)return res.status(409).json({error:"Aggiornamento in corso. Riprova dopo il deploy."});
 renderChangeBusy=true;
 try{
   await refreshAccessUsers();
   const hash=accessHash(code);let user=null;
   for(const u of accessUsers.values()){if(u.id!=="owner"&&accessEqual(u.hash,hash)&&u.active)user=u}
   if(!user||user.inviteUsedAt!==null)return res.status(401).json({error:"Codice non valido, già utilizzato o revocato."});
   // Prepare the session before consuming the invite; issue only after persistence.
   const session=seal({kind:"user-session",uid:user.id,exp:Date.now()+30*86400000});
   const updated={...user,inviteUsedAt:Date.now()};
   await saveRenderSetting("DADO_ACCESS_USERS",JSON.stringify([...accessUsers.values()].map(u=>u.id===user.id?updated:u)));
   accessUsers.set(user.id,updated);
   res.cookie("dado_user",session,{httpOnly:true,secure:true,sameSite:"strict",path:"/",maxAge:30*86400000});
   accessTouch(user.id);res.json({ok:true});
 }catch{return res.status(503).json({error:"Attivazione non confermata. Se il codice risulta usato, chiedi un nuovo invito all’amministratore."})}
 finally{renderChangeBusy=false}
}));
app.post("/admin/login",accessAsync(async(req,res)=>{
 if(!sameOrigin(req))return accessDenied(res);
 if(!adminReady())return accessFail(res);
 if(!loginAllowed(req))return res.status(429).json({error:"Troppi tentativi. Riprova tra 10 minuti."});
 if(!verifyAdminPassword(req.body?.secret))return res.status(401).json({error:"Password non valida."});
 setAccessCookie(res,"dado_admin",{kind:"admin-session-v2",verifier:accessHash(adminVerifier)},8*3600);
 setAccessCookie(res,"dado_user",{kind:"user-session",uid:"owner"},30*86400);
 accessTouch("owner");res.json({ok:true});
}));
app.post("/admin/logout",(req,res)=>{
 if(!sameOrigin(req))return accessDenied(res);
 for(const name of ["dado_admin","dado_user"])res.clearCookie(name,{httpOnly:true,secure:true,sameSite:"strict",path:"/"});
 res.json({ok:true});
});

function managementReady(){return !!renderAdminKey.trim()}
async function renderAdminRequest(method,path,body){
 const r=await fetch("https://api.render.com/v1/services/"+renderAdminService+path,{method,redirect:"error",headers:{Authorization:"Bearer "+renderAdminKey,"Content-Type":"application/json",Accept:"application/json"},body:JSON.stringify(body),signal:AbortSignal.timeout(12000)});
 if(!r.ok)throw Error("Render HTTP "+r.status);
 if(method==="GET")return r.json();
}
async function refreshAccessUsers(){
 const data=await renderAdminRequest("GET","/env-vars/DADO_ACCESS_USERS");
 const item=data?.envVar||data;
 if(typeof item?.value!=="string")throw Error("Invalid registry");
 const registry=loadAccessUsers(item.value);
 if(!registry.get("owner")?.active)throw Error("Invalid registry");
 accessUsers.clear();for(const [id,u] of registry)accessUsers.set(id,u);
}
async function saveRenderSetting(key,value){
 if(!["DADO_ACCESS_USERS","DADO_ADMIN_VERIFIER"].includes(key))throw Error("Invalid setting");
 await renderAdminRequest("PUT","/env-vars/"+key,{value});
 renderChangePending=true;
 try{await renderAdminRequest("POST","/deploys",{deployMode:"deploy_only"});return true}catch{return false}
}
function managementRoute(fn){return accessAsync(async(req,res)=>{
 if(!ownerSession(req)||!sameOrigin(req))return accessDenied(res);
 if(!managementReady())return res.status(503).json({error:"Chiave API Render non configurata."});
 if(renderChangeBusy||renderChangePending)return res.status(409).json({error:"Modifica in corso. Attendi il deploy."});
 if(!loginAllowed(req))return res.status(429).json({error:"Troppi tentativi. Riprova tra 10 minuti."});
 if(!verifyAdminPassword(req.body?.password))return res.status(401).json({error:"Password amministratore non valida."});
 renderChangeBusy=true;
 try{await refreshAccessUsers();await fn(req,res)}catch{res.status(502).json({error:"Operazione non confermata. Controlla Render prima di riprovare."})}finally{renderChangeBusy=false}
})}
app.post("/admin/invite",managementRoute(async(req,res)=>{
 const name=typeof req.body?.name==="string"?req.body.name.trim():"";
 if(!name||name.length>60||accessUsers.size>=100)return res.status(400).json({error:"Nome non valido o limite utenti raggiunto."});
 const id=crypto.randomBytes(12).toString("hex"),code=crypto.randomBytes(24).toString("base64url"),user={id,name,active:true,hash:accessHash(code),inviteUsedAt:null};
 const deployed=await saveRenderSetting("DADO_ACCESS_USERS",JSON.stringify([...accessUsers.values(),user]));
 accessUsers.set(id,user);res.json({code,deployed});
}));
app.post("/admin/reinvite",managementRoute(async(req,res)=>{
 const u=accessUser(req.body?.id);
 if(!u||u.id==="owner"||!u.active)return res.status(400).json({error:"Seleziona un utente attivo."});
 const code=crypto.randomBytes(24).toString("base64url"),updated={...u,hash:accessHash(code),inviteUsedAt:null};
 const deployed=await saveRenderSetting("DADO_ACCESS_USERS",JSON.stringify([...accessUsers.values()].map(v=>v.id===u.id?updated:v)));
 accessUsers.set(u.id,updated);res.json({code,deployed});
}));
app.post("/admin/state",managementRoute(async(req,res)=>{
 const u=accessUser(req.body?.id);
 if(!u||u.id==="owner"||typeof req.body?.active!=="boolean")return res.status(400).json({error:"Utente o stato non valido."});
 const updated={...u,active:req.body.active};
 const deployed=await saveRenderSetting("DADO_ACCESS_USERS",JSON.stringify([...accessUsers.values()].map(v=>v.id===u.id?updated:v)));
 accessUsers.set(u.id,updated);res.json({deployed});
}));
app.post("/admin/password",managementRoute(async(req,res)=>{
 const pw=req.body?.newPassword;
 if(typeof pw!=="string"||pw.length<10||pw.length>256||pw!==req.body?.confirmPassword||pw===req.body.password)return res.status(400).json({error:"Usa una nuova password di almeno 10 caratteri e confermala."});
 const salt=crypto.randomBytes(16),hash=crypto.scryptSync(pw,salt,32,{N:16384,r:8,p:1}),next=salt.toString("hex")+":"+hash.toString("hex");
 const deployed=await saveRenderSetting("DADO_ADMIN_VERIFIER",next);
 adminVerifier=next;
 for(const name of ["dado_admin","dado_user"])res.clearCookie(name,{httpOnly:true,secure:true,sameSite:"strict",path:"/"});
 res.json({deployed});
}));
app.get("/admin",(req,res)=>{
 if(!ownerSession(req))return res.type("html").send(adminLoginPage());
 const users=[...accessUsers.values()].map(u=>({id:u.id,name:u.name,owner:u.id==="owner",active:u.active,inviteUsedAt:u.inviteUsedAt,lastSeen:accessActivity.get(u.id)||null,...(accessStats.get(u.id)||{requests:0,streams:0,lastEvent:null,sources:{sv:0,hf:0,es:0}})}));
 const data={users,started:accessStartedAt,version:"3.5.8",management:managementReady(),pending:renderChangeBusy||renderChangePending};
 const body='<section><h2>Panoramica</h2><div id="summary"></div><small id="since"></small><p>Le statistiche si azzerano al riavvio. Contano richieste e fonti offerte, non le partite effettivamente viste.</p></section><section id="management"><h2>Gestione accessi</h2><p>Ogni modifica richiede un deploy. Il codice di invito è monouso: conservalo e invialo soltanto al destinatario.</p><form id="invite-form"><h3>Crea nuovo utente</h3><label for="invite-name">Nome del nuovo utente</label><input id="invite-name" maxlength="60" required><label for="invite-password">Password amministratore (per autorizzare il nuovo utente)</label><input id="invite-password" type="password" autocomplete="current-password" required><button class="primary">Genera codice invito monouso</button></form><form id="password-form"><h3>Cambia password amministratore</h3><label for="current-password">Password amministratore attuale</label><input id="current-password" type="password" autocomplete="current-password" required><label for="new-password">Nuova password amministratore (minimo 10 caratteri)</label><input id="new-password" type="password" minlength="10" maxlength="256" autocomplete="new-password" required><label for="confirm-password">Conferma nuova password amministratore</label><input id="confirm-password" type="password" minlength="10" maxlength="256" autocomplete="new-password" required><button class="primary">Cambia password amministratore</button></form></section><section><h2>Utenti autorizzati</h2><div id="users"></div><p id="management-note"></p><p id="invite-code"></p><button id="copy-invite" hidden>Copia codice</button><button onclick="location.reload()">Aggiorna</button></section><p><a href="/configure">Configura addon</a> · <button id="logout">Esci</button></p><p id="status" role="status"></p>';
 const js=accessClient+'const data='+JSON.stringify(data).replace(/</g,"\\u003c")+';'+String.raw`
const fmt=t=>t?new Date(t).toLocaleString("it-IT",{timeZone:"Europe/Rome"}):"non rilevata";
el("summary").textContent=data.users.filter(u=>u.active).length+" autorizzati · "+data.users.filter(u=>!u.active).length+" revocati · v"+data.version;
el("since").textContent="Statistiche dal "+fmt(data.started);
for(const u of data.users){const a=document.createElement("article"),n=document.createElement("strong"),d=document.createElement("small"),r=document.createElement("span"),e=document.createElement("span"),f=document.createElement("small");n.textContent=u.name+(u.owner?" · Amministratore":"");d.textContent=(u.active?"Attivo":"Revocato")+" · Ultima attività: "+fmt(u.lastSeen);r.textContent="Richieste addon: "+u.requests+" · Richieste streaming: "+u.streams;e.textContent="Ultimo evento richiesto: "+(u.lastEvent||"—");f.textContent="Fonti offerte: StremVerse "+u.sources.sv+" · Highfly "+u.sources.hf+" · EasySports "+u.sources.es;a.append(n,d,r,e,f);if(!u.owner){const info=document.createElement("small");info.textContent=u.inviteUsedAt===null?"Invito: non utilizzato":u.inviteUsedAt===1?"Invito precedente: rigenera codice":"Invito utilizzato: "+fmt(u.inviteUsedAt);a.append(info)}if(!u.owner&&data.management&&!data.pending){const p=document.createElement("input"),b=document.createElement("button");p.type="password";p.autocomplete="current-password";p.placeholder="Password amministratore";b.textContent=u.active?"Revoca":"Riattiva";b.className="manage-action";b.onclick=()=>changeState(u,p);a.append(p,b);if(u.active){const again=document.createElement("button");again.className="manage-action";again.textContent="Rigenera codice invito";again.onclick=()=>reinvite(u,p);a.append(again)}}el("users").append(a)}

let issuedCode="",busy=data.pending;
el("management").hidden=!data.management;
el("management-note").textContent=!data.management?"Gestione non attiva: configura DADO_RENDER_API_KEY su Render.":data.pending?"Modifica in corso: aggiorna dopo il deploy.":"Le modifiche sono salvate su Render.";
function lock(v){busy=v;for(const b of document.querySelectorAll("#management button,.manage-action"))b.disabled=v}
lock(busy);
function outcome(d){el("status").textContent=d.deployed?"Modifica salvata. Deploy richiesto.":"Modifica salvata, ma il deploy non è stato confermato: avvialo da Render.";lock(true)}
async function changeState(u,p){
 if(busy||!confirm((u.active?"Revocare ":"Riattivare ")+u.name+"?"))return;
 const password=p.value;p.value="";lock(true);try{outcome(await post("/admin/state",{id:u.id,active:!u.active,password}))}catch(e){showError(e);lock(false)}
}
async function reinvite(u,p){
 if(busy||!confirm("Rigenerare l’invito per "+u.name+"? Il vecchio codice sarà annullato; i manifest già installati resteranno validi."))return;
 const password=p.value;p.value="";lock(true);
 try{const d=await post("/admin/reinvite",{id:u.id,password});issuedCode=d.code;el("invite-code").textContent="Nuovo codice monouso: "+issuedCode;el("copy-invite").hidden=false;outcome(d);el("invite-code").scrollIntoView({block:"center"});}catch(e){showError(e);lock(false)}
}
el("invite-form").onsubmit=async e=>{
 e.preventDefault();if(busy)return;const password=el("invite-password").value;el("invite-password").value="";
 lock(true);try{const d=await post("/admin/invite",{name:el("invite-name").value,password});issuedCode=d.code;el("invite-code").textContent="Conserva il codice monouso: "+issuedCode;el("copy-invite").hidden=false;el("invite-name").value="";outcome(d)}catch(e){showError(e);lock(false)}
};
el("copy-invite").onclick=async()=>{try{await navigator.clipboard.writeText(issuedCode);el("status").textContent="Codice copiato."}catch(e){showError(e)}};
el("password-form").onsubmit=async e=>{
 e.preventDefault();if(busy)return;
 const password=el("current-password").value,newPassword=el("new-password").value,confirmPassword=el("confirm-password").value;
 if(newPassword!==confirmPassword){el("status").textContent="Le password non coincidono.";return}
 lock(true);try{const d=await post("/admin/password",{password,newPassword,confirmPassword});e.target.reset();outcome(d);el("status").textContent+=" Accedi nuovamente con la nuova password."}catch(e){showError(e);lock(false)}
};

el("logout").onclick=async()=>{try{await post("/admin/logout",{});location.replace("/admin")}catch(e){showError(e)}};
`;
 res.type("html").send(accessPage("Dado Live TV — Admin",body,js));
});
app.get(["/artwork/v1/:id.jpg", "/artwork/v2/:id.jpg", "/artwork/v3/:id.jpg", "/artwork/v4/:id.jpg", "/artwork/v5/:id.jpg", "/artwork/v6/:id.jpg"], async (req, res) => {
  const id = req.params.id;
  const version = req.path.startsWith("/artwork/v6/") ? "v6" : req.path.startsWith("/artwork/v5/") ? "v5" : req.path.startsWith("/artwork/v4/") ? "v4" : req.path.startsWith("/artwork/v3/") ? "v3" : req.path.startsWith("/artwork/v2/") ? "v2" : "v1";
  if (!/^[a-f0-9]{64}$/.test(id)) return res.sendStatus(404);
  try {
    let source = artworkRefs.get(id);
    if (!source) {
      // A cached client may request an image after a Render restart.
      const matches=item=>item.poster && !(item.posterRank===0&&item.posterShape==="poster")&&artworkId(item,version)===id;
      let event=[...catalogCache.events,...Array.from(sportCaches.values()).flatMap(c=>c.events)].find(matches);
      if(!event){
        const football=await getCachedCatalog().catch(()=>[]);
        event=football.find(matches);
      }
      if(!event){
        const groups=await Promise.allSettled(["motors","tennis"].map(getSportCatalog));
        event=groups.flatMap(g=>g.status==="fulfilled"?g.value:[]).find(matches);
      }
      if (event) {
        source = artworkReference(event);
        rememberBounded(artworkRefs, id, source, 1000);
      }
    }
    if (!source) return res.sendStatus(404);
    const buffer = await renderPortrait(id, source, version);
    res.set("Cache-Control", "public, max-age=1800");
    return res.type("jpeg").send(buffer);
  } catch {
    // Never expose upstream URLs or credentials through errors or logs.
    res.set("Cache-Control", "no-store");
    return res.sendStatus(502);
  }
});



/* Competition-only hero: independent of posters and match artwork. */
const heroLeagues = Object.freeze({
  48:["CARABAO CUP","#08613f","#dfc346"],
  81:["DFB-POKAL","#55401c","#edc65d"],
  4:["UEFA EURO","#1c376c","#8ab9ff"],
  6:["AFRICA CUP OF NATIONS","#165b3d","#85d468"],
  10:["AMICHEVOLE","#10485c","#73d8ef"],
  15:["FIFA CLUB WORLD CUP","#4e3515","#f5d378"],
  45:["FA CUP","#76202e","#ff6670"],
  66:["COUPE DE FRANCE","#12376c","#81b7ff"],
  143:["COPA DEL REY","#702333","#ffbc47"],
  531:["UEFA SUPER CUP","#233a60","#94c4ff"],
  547:["SUPERCOPPA ITALIANA","#173d81","#29baff"],
  960:["EUROPEAN QUALIFIERS","#3d4066","#a8bfff"],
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
});
const leagueHeroCache=new Map(), leagueHeroInFlight=new Map();
// Accept common localized aliases for hero matching only.
function heroCompetitionId(value) {
  const label=sportText(cleanPosterText(value));
  if(!label || isOtherSport(label) || /\b(?:women|woman|womens|female|femminile|femminili|femenino|femenina|feminino|feminine|feminin|frauen|ladies|youth|giovanili|primavera|academy|under|reserves?|u\s?(?:15|16|17|18|19|20|21|22|23)|2 bundesliga|bundesliga 2|ligue 2|laliga 2|segunda division|liga portugal 2)\b/.test(label))return null;
  if(/\b(?:brazil|brasil|brasileiro|ecuador)\b/.test(label)&&/\bserie [ab]\b/.test(label))return null;
  const qualifying=/\b(?:qualif\w*|qualifying|eliminatorias|eliminatoires|qualificazione|qualificazioni)\b/.test(label);
  if(qualifying){
    return /\b(?:european qualifiers|european qualification|european qualifying|qualificazioni europee|qualificazioni mondiali europa|world cup qualif\w* (?:europe|uefa)|world cup qualifying (?:europe|uefa)|(?:uefa|europe) (?:fifa )?world cup qualif\w*|euro(?:pean)? (?:championship )?qualif\w*|qualificazioni (?:agli )?europei|qualificazioni mondiali (?:uefa|europee)|eliminatorias europeas|eliminatoires europeennes)\b/.test(label)?960:null;
  }
  const rules=[
    [/\b(?:carabao cup|efl cup|english league cup|england league cup|football league cup|coppa di lega inglese|coppa della lega inglese|coppa di lega d inghilterra|coppa di lega in inghilterra)\b/,48],
    [/\b(?:dfb pokal|dfb cup|german cup|germany cup|coppa di germania|coppa tedesca|coupe d allemagne)\b/,81],
    [/\b(?:fifa club world cup|club world cup|mondiale per club|mondiali per club|coppa del mondo per club|mundial de clubes|coupe du monde des clubs)\b/,15],
    [/\b(?:uefa super cup|uefa supercup|supercoppa europea|super coupe europeenne|supercopa de europa)\b/,531],
    [/\b(?:supercoppa italiana|italian super cup|italian supercoppa|italy super cup|italy supercup|supercoppa italia|supercoppa italiana di calcio|supercoppa frecciarossa)\b/,547],
    [/\b(?:coupe de france|coppa di francia|french cup|france cup)\b/,66],
    [/\b(?:fa cup|emirates fa cup|coppa d inghilterra)\b/,45],
    [/\b(?:copa del rey|spanish cup|coppa del re)\b/,143],
    [/\b(?:africa cup of nations|african cup of nations|afcon|coppa d africa|coppa africa|coupe d afrique des nations)\b/,6],
    [/\b(?:friendlies|friendly|amichevole|amichevoli|amistoso|amistosos|match amical|matchs amicaux)\b/,10],
    [/\b(?:uefa euro(?: \d{4})?|euro \d{4}|europei(?: \d{4})?|uefa european championship|euro championship|european championship)\b/,4],
    [/\b(?:uefa nations league|nations league|nation league)\b/,5],
    [/\b(?:fifa world cup|mondiali di calcio|coppa del mondo|mondiale di calcio|world cup|coupe du monde)\b/,1],
    [/\b(?:conmebol libertadores|copa libertadores|coppa libertadores|libertadores)\b/,13],
    [/\b(?:conmebol sudamericana|copa sudamericana|coppa sudamericana|sudamericana)\b/,11],
    [/\b(?:conmebol copa america|copa america|coppa america)\b/,9],
    [/\b(?:serie a enilive|serie a tim|italian serie a|serie a italy|serie a italia|serie a)\b/,135],
    [/\b(?:serie bkt|serie b italy|serie b italia|serie b)\b/,136],
    [/\b(?:laliga ea sports|la liga ea sports|spanish la liga|spain primera division|primera division espana|primera division spain|campeonato nacional de liga|laliga|la liga)\b/,140],
    [/\b(?:english premier league|premier league england|premier league)\b/,39],
    [/\b(?:ligue 1 mcdonald s|ligue 1 france|french ligue 1|ligue 1)\b/,61]
  ];
  // Avoid assigning a men's senior HERO to unrelated regional competitions.
  if(/\b(?:concacaf|afc|caf|ofc|asian|african|scottish|russian|ukrainian|egyptian|indian|canadian)\b/.test(label)&&! /\b(?:afcon|africa cup of nations|african cup of nations|coppa d africa|coupe d afrique des nations)\b/.test(label))return null;
  const extra=rules.find(([pattern])=>pattern.test(label));
  if(extra)return extra[1];
  return competitionLogoId(value);
}
// Public fixture metadata only, independent of stream providers. ESPN's
// scoreboard is undocumented; failures must never block the catalog.
const heroCalendarLeagues=Object.freeze({
  "eng.league_cup":48,"ger.dfb_pokal":81,
  "eng.fa":45,"esp.copa_del_rey":143,"fra.coupe_de_france":66,"ita.super_cup":547,
  "uefa.super_cup":531,"fifa.cwc":15,"uefa.euro":4,"fifa.friendly":10,"fifa.worldq.uefa":960,"uefa.euroq":960,
  "caf.nations":6,
  "eng.1":39,"ger.1":78,"ita.1":135,"ita.2":136,"ita.coppa_italia":137,
  "esp.1":140,"fra.1":61,"ned.1":88,"uefa.europa.conf":848,
  "uefa.champions":2,"uefa.europa":3,"por.1":94,
  "fifa.world":1,"uefa.nations":5,"conmebol.america":9,
  "conmebol.libertadores":13,"conmebol.sudamericana":11
});
const heroCalendarCache=new Map();
let heroCalendarPending=null,heroCalendarNext=0;
function calendarTeamKey(value){
  const key=heroTeamKey(value);
  const aliases={
    "atalanta bc":"atalanta","atalanta bergamasca":"atalanta","hellas verona":"verona",
    "pisa sc":"pisa","pisa sporting":"pisa","ac pisa 1909":"pisa","pisa 1909":"pisa","uc sampdoria":"sampdoria","u c sampdoria":"sampdoria",
    "virtus entella":"entella","lr vicenza":"vicenza","l r vicenza":"vicenza","vicenza virtus":"vicenza","fc sudtirol":"sudtirol","ac reggiana":"reggiana",
    "us catanzaro":"catanzaro","catanzaro 1929":"catanzaro","us avellino":"avellino","avellino 1912":"avellino","ss juve stabia":"juve stabia",
    "ascoli picchio":"ascoli","ascoli 1898":"ascoli","us cremonese":"cremonese","modena fc":"modena","padova 1910":"padova","mantova 1911":"mantova",
    "us lecce":"lecce","lecce us":"lecce","cagliari calcio":"cagliari",
    "milan ac":"milan","associazione calcio milan":"milan",
    "juventus turin":"juventus","juventus fc":"juventus",
    "internazionale milano":"inter","inter milano":"inter",
    "real sociedad san sebastian":"real sociedad","sevilla fc":"sevilla",
    "as monaco":"monaco","olympique lyonnais":"lyon",
    "borussia dortmund":"borussia dortmund","bayer leverkusen":"bayer leverkusen",
    "psv eindhoven":"psv","ajax amsterdam":"ajax","feyenoord rotterdam":"feyenoord"
  };
  return aliases[key]||key;
}
function calendarPair(a,b){
  return a&&b&&a!==b?[a,b].sort().join("|"):"";
}
function calendarEventKeys(fixture){
  const sides=fixture?.competitions?.[0]?.competitors;
  if(!Array.isArray(sides)||sides.length!==2)return [];
  const names=sides.map(side=>{
    const t=side.team||{};
    return [...new Set([t.displayName,t.shortDisplayName,t.name]
      .filter(v=>typeof v==="string"&&v.trim()).map(openFootballTeamKey).filter(Boolean))];
  });
  return [...new Set(names[0].flatMap(a=>names[1].map(b=>calendarPair(a,b))).filter(Boolean))];
}
// OpenFootball supplies matchday only; ESPN remains authoritative for fixtures,
// kickoff and cup stages. Separate bounded daily cache, never awaited by clients.
const openFootballLeagues=Object.freeze({135:["it.1",38],39:["en.1",38],140:["es.1",38],78:["de.1",34],61:["fr.1",34],88:["nl.1",34],94:["pt.1",34]});
const openFootballRounds=new Map();
let openFootballPending=null,openFootballNext=0;
function openFootballSeason(now){
  const p=romeParts(now),y=p.month>=7?p.year:p.year-1;
  return y+"-"+String(y+1).slice(-2);
}
function openFootballTeamKey(value){
  const k=calendarTeamKey(value);
  const aliases={
    // Exact cross-provider names, including local-language UEFA club names.
    "sk slavia praha":"slavia prague","sk slavia prague":"slavia prague","slavia praha":"slavia prague","slavia prag":"slavia prague","sk slavia prag":"slavia prague",
    "brugge kv":"brugge","kv brugge":"brugge","bruges":"brugge","bruges kv":"brugge","club brugge kv":"brugge",
    "bayern muenchen":"bayern","bayern munich":"bayern","bayern munchen":"bayern",
    "fk bodo glimt":"bodo glimt","bodo glimt fk":"bodo glimt","fk qarabag":"qarabag","qarabag fk":"qarabag","qarabag agdam":"qarabag",
    "olympiakos":"olympiacos","olympiacos piraeus":"olympiacos","olympiakos piraeus":"olympiacos",
    "afc bournemouth":"bournemouth","brighton hove albion":"brighton","brighton and hove albion":"brighton",
    "newcastle united":"newcastle","tottenham hotspur":"tottenham","sunderland afc":"sunderland","hull city afc":"hull city",
    "bologna 1909":"bologna","como 1907":"como","genoa cfc":"genoa","parma 1913":"parma",
    "acf fiorentina":"fiorentina","sassuolo us":"sassuolo","us sassuolo":"sassuolo","us lecce":"lecce",
    "atalanta bc":"atalanta","internazionale milano":"inter","internazionale":"inter",
    "ca osasuna":"osasuna","atletico madrid":"atletico madrid","rc celta vigo":"celta vigo","celta":"celta vigo",
    "rc deportivo la coruna":"deportivo coruna","deportivo la coruna":"deportivo coruna","deportivo la coruna":"deportivo coruna",
    "rcd espanyol barcelona":"espanyol","espanyol barcelona":"espanyol","rayo vallecano madrid":"rayo vallecano",
    "real betis balompie":"real betis","real racing santander":"racing santander","racing santander":"racing santander",
    "real sociedad":"real sociedad","levante ud":"levante","athletic bilbao":"athletic","real betis seville":"real betis","racing club santander":"racing santander","rcd espanyol":"espanyol","rc deportivo coruna":"deportivo coruna",
    "1 koln":"koln","cologne":"koln","1 union berlin":"union berlin","1 fsv mainz 05":"mainz","mainz 05":"mainz",
    "bayer leverkusen":"bayer leverkusen","schalke":"schalke","hamburger sv":"hamburg","hamburg sv":"hamburg",
    "sc freiburg":"freiburg","sc paderborn 07":"paderborn","paderborn 07":"paderborn",
    "sv 07 elversberg":"elversberg","sv elversberg":"elversberg","sv werder bremen":"werder bremen",
    "tsg 1899 hoffenheim":"hoffenheim","tsg hoffenheim":"hoffenheim","vfb stuttgart":"stuttgart",
    "aj auxerre":"auxerre","angers sco":"angers","es troyes":"troyes","lille osc":"lille","ogc nice":"nice",
    "paris saint germain":"psg","paris sg":"psg","rc strasbourg alsace":"strasbourg","rc strasbourg":"strasbourg",
    "racing lens":"lens","rc lens":"lens","stade brestois 29":"brest","stade brestois":"brest",
    "stade rennais 1901":"rennes","stade rennais":"rennes",
    "afc ajax":"ajax","twente 65":"twente","sbv excelsior":"excelsior","sc cambuur leeuwarden":"cambuur",
    "sc cambuur":"cambuur","sc heerenveen":"heerenveen","telstar 1963":"telstar","willem ii tilburg":"willem ii",
    "academico viseu":"academico viseu","cd nacional":"nacional","cd santa clara":"santa clara",
    "estrela amadora":"estrela amadora","cs maritimo":"maritimo","gd estoril praia":"estoril","estoril praia":"estoril",
    "sport lisboa e benfica":"benfica","sl benfica":"benfica","s l benfica":"benfica","nacional madeira":"nacional","cd nacional madeira":"nacional","sporting braga":"braga","sporting clube braga":"braga","sporting clube portugal":"sporting cp",
    "sporting lisbon":"sporting cp","vitoria guimaraes":"vitoria guimaraes","vitoria sc":"vitoria guimaraes"
  };
  return aliases[k]||k;
}
function openFootballIndex(data,total){
  if(!Array.isArray(data?.matches)||data.matches.length!==total*(total/2+1)/2)throw Error("Unexpected schedule size");
  const rounds=new Map(),pairs=new Map(),teams=new Set(),names=new Map();
  for(const m of data.matches){
    const round=Number(/^Matchday (\d{1,2})$/i.exec(String(m.round||""))?.[1]);
    const a=openFootballTeamKey(m.team1),b=openFootballTeamKey(m.team2);
    const date=String(m.date||"");
    const day=Date.parse(date+"T00:00:00Z");
    if(!Number.isInteger(round)||round<1||round>total||!a||!b||a===b||!/^\d{4}-\d{2}-\d{2}$/.test(date)||!Number.isFinite(day))throw Error("Invalid fixture");
    for(const [key,name] of [[a,m.team1],[b,m.team2]]){
      if(names.has(key)&&names.get(key)!==name)throw Error("Team alias collision");
      names.set(key,name);teams.add(key);
    }
    const key=calendarPair(a,b);
    if(!pairs.has(key))pairs.set(key,[]);
    pairs.get(key).push({round,day,home:a,away:b});
    rounds.set(round,(rounds.get(round)||0)+1);
  }
  if(teams.size!==total/2+1||rounds.size!==total||[...rounds.values()].some(n=>n!==teams.size/2)||[...pairs.values()].some(v=>v.length!==2||v[0].home!==v[1].away||v[0].away!==v[1].home||(v[0].round<=total/2)===(v[1].round<=total/2)))throw Error("Incomplete or unexpected competition format");
  return pairs;
}
// Serie B 2026/27 published regular-season fixture pairings (38 rounds).
// Source: https://sport.sky.it/calcio/serie-b/2026/07/22/calendario-serie-b-2026-2027-giornate-partite
// Nominal round dates are for identity checks only; kickoff is still supplied by ESPN/providers.
// This snapshot is season-scoped and validated with the same checks as OpenFootball.
const serieB2026Teams=["arezzo","ascoli","avellino","benevento","carrarese","catanzaro","cesena","cremonese","empoli","verona","juve stabia","mantova","modena","padova","palermo","pisa","sampdoria","sudtirol","vicenza","entella"];
const serieB2026Rounds=[
  ["2026-08-22","CA DM EL GQ IH JB SF OK PN RT"],
  ["2026-08-29","AO BE CS DR HM LI NJ PF QK TG"],
  ["2026-09-05","BD EI GL HN JA KP MC OQ RF TS"],
  ["2026-09-12","CO DJ FE GH IA SK LQ NB PT RM"],
  ["2026-09-19","AR BC ED HT JS KG LP MI ON QF"],
  ["2026-10-10","AH CQ DG FL IO SP MJ NE RB TK"],
  ["2026-10-17","BI DS EM GC JF KR LO NT PH QA"],
  ["2026-10-24","AD CN FB HK IS JP MG OE RQ TL"],
  ["2026-10-27","BQ DF EA GI KJ SM LH NR PO TC"],
  ["2026-10-31","AB CP FN HD IK JE ML OS QT RG"],
  ["2026-11-07","BO DC EQ GF KA SH LJ NI PR TM"],
  ["2026-11-21","AN BS CL ET FO IP JG MK QD RH"],
  ["2026-11-24","DI GB HC KF SE LA NQ OR PM TJ"],
  ["2026-11-28","AP BT EK FC IJ SG MN OD QH RL"],
  ["2026-12-05","CR GE HF JO KD LB MA NS PQ TI"],
  ["2026-12-08","AG BK DN EP FT IR JC SL OH QM"],
  ["2026-12-12","CI GO HE KN LD MF PB QS RJ TA"],
  ["2026-12-19","BM DP EC FA IQ JH KL SR NG OT"],
  ["2026-12-27","AS CK FI GP HB LN MO QJ RE TD"],
  ["2027-01-09","AJ BF GM KQ ST LE NH OI PC RD"],
  ["2027-01-16","BR CT DA EN FG HS IM JK OP QL"],
  ["2027-01-23","AI GD KH SB LC ME NF PJ RO TQ"],
  ["2027-01-30","BN CG DQ ES FK HP IL JM OA TR"],
  ["2027-02-06","DH GJ KE SO LF MT NA PI QB RC"],
  ["2027-02-13","AQ CB FJ HG ID SN MR OL PK TE"],
  ["2027-02-20","BP DL EF GS HO JT KI NM QC RA"],
  ["2027-02-27","AE FR IB KM SC LG OJ PD QN TH"],
  ["2027-03-02","BA CF DK EO GT HQ JI MP NL RS"],
  ["2027-03-06","AK CJ FH IE LR ND OM PS QG TB"],
  ["2027-03-13","DT ER FP GN HL IC JQ KO SA MB"],
  ["2027-03-20","AM BH CD EG SJ LK NO QI RP TF"],
  ["2027-04-03","DB FS GR HA IN JL KT MQ OC PE"],
  ["2027-04-10","AF BG CH EJ SD LM NK QO RI TP"],
  ["2027-04-17","AL FD HR IT JN KC MS OB PG QE"],
  ["2027-04-24","BL CM DE FQ GK HJ SI PA RN TO"],
  ["2027-05-01","AC EB IG JD KS LT MH NP OF QR"],
  ["2027-05-08","BJ CE DO FM GA HI SQ PL RK TN"],
  ["2027-05-14","AT EH IF JR KB LS MD NC OG QP"]
];
let serieB2026Pairs=null;
function serieBSeasonIndex(now){
  if(openFootballSeason(now)!=="2026-27")return null;
  if(!serieB2026Pairs){
    const matches=serieB2026Rounds.flatMap(([date,codes],i)=>codes.split(" ").map(code=>({
      round:"Matchday "+(i+1),date,team1:serieB2026Teams[code.charCodeAt(0)-65],team2:serieB2026Teams[code.charCodeAt(1)-65]
    })));
    serieB2026Pairs=openFootballIndex({matches},38);
  }
  return {season:"2026-27",total:38,pairs:serieB2026Pairs,expires:Infinity};
}
function refreshOpenFootballRounds(){
  if(openFootballPending)return openFootballPending;
  const now=Date.now();
  if(now<openFootballNext)return Promise.resolve();
  openFootballNext=now+60*60000;
  const season=openFootballSeason(now),jobs=Object.entries(openFootballLeagues);
  const work=(async()=>{
    let succeeded=0;
    for(let i=0;i<jobs.length;i+=3)await Promise.allSettled(jobs.slice(i,i+3).map(async([id,[file,total]])=>{
      try{
        const data=await getJsonRaw("https://raw.githubusercontent.com/openfootball/football.json/master/"+season+"/"+file+".json",6500);
        const pairs=openFootballIndex(data,total);
        openFootballRounds.set(Number(id),{season,total,pairs,expires:Date.now()+3*86400000});succeeded++;
      }catch{}
    }));
    openFootballNext=Date.now()+(succeeded===jobs.length?24*60:60)*60000;
    console.log("OPENFOOTBALL_ROUNDS",JSON.stringify({season,succeeded,total:jobs.length}));
  })().finally(()=>{openFootballPending=null;});
  openFootballPending=work;return work;
}
// Matchday belongs to the home/away fixture, not the week it happens to be played.
function calendarHomeAway(fixture){
  const sides=fixture?.competitions?.[0]?.competitors;
  if(!Array.isArray(sides)||sides.length!==2)return null;
  const keys=side=>[...new Set([side?.team?.displayName,side?.team?.shortDisplayName,side?.team?.name].filter(v=>typeof v==="string"&&v.trim()).map(openFootballTeamKey).filter(Boolean))];
  const home=sides.find(x=>x.homeAway==="home"),away=sides.find(x=>x.homeAway==="away");
  return home&&away?{home:keys(home),away:keys(away)}:null;
}
function supplementalMatchday(event,row,now=Date.now(),timing=null){
  const explicit=heroCompetitionId(event.competition);
  const candidates=[...new Set((event.heroCompetitionIds||[]).filter(id=>heroLeagues[id]))];
  const league=row?.id||explicit||(candidates.length===1&&candidates[0]===136?136:null);
  if(!league||(explicit&&explicit!==league))return null;
  const index=league===136?serieBSeasonIndex(now):openFootballRounds.get(league);
  const start=row?.start??timing?.start;
  if(!index||index.expires<now||index.season!==openFootballSeason(now)||!Number.isFinite(start)||openFootballSeason(start)!==index.season)return null;
  const sides=getMatchSides(cleanPosterText(event.name));
  if(sides.length!==2||sides.some(x=>unwanted(x)||isReserveTeamSide(x)))return null;
  const [home,away]=sides.map(openFootballTeamKey),key=calendarPair(home,away);
  if(!key)return null;
  const fixtures=index.pairs.get(key)||[];
  const p=romeParts(start),day=Date.UTC(p.year,p.month-1,p.day);
  const nearby=fixtures.filter(x=>Math.abs(x.day-day)<=3*86400000);
  let match=null;
  if(nearby.length===1){
    match=nearby[0];
    // A conflicting confirmed home/away identity must not produce the wrong round.
    if(row?.order&&(!row.order.home.includes(match.home)||!row.order.away.includes(match.away)))return null;
    if(!row&&(match.home!==home||match.away!==away))return null;
  }else if(nearby.length===0){
    // For rescheduled games, require ESPN home/away or agreement of two independent
    // provider titles, an explicit competition and a precise, consistent kickoff.
    let directed=[];
    if(row?.order){
      directed=fixtures.filter(x=>row.order.home.includes(x.home)&&row.order.away.includes(x.away));
    }else if(explicit===league&&timing?.precise){
      const evidence=event.fixtureEvidence||[];
      const same=evidence.filter(e=>e.home===home&&e.away===away&&(!e.league||e.league===league));
      if(new Set(same.map(e=>e.source)).size>=2&&same.length===evidence.length)directed=fixtures.filter(x=>x.home===home&&x.away===away);
    }
    if(directed.length===1)match=directed[0];
  }
  if(!match||row?.detail?.round&&row.detail.round!==match.round)return null;
  return {round:match.round,half:match.round<=index.total/2?"Girone di andata":"Girone di ritorno"};
}

function refreshHeroCalendar(){
  void refreshOpenFootballRounds().catch(()=>{});
  if(heroCalendarPending)return heroCalendarPending;
  if(Date.now()<heroCalendarNext)return Promise.resolve();
  const now=Date.now(),day=86400000;
  // ESPN may reject YYYYMMDD-YYYYMMDD; request calendar months instead.
  const firstDay=dayKey(now-day), lastDay=dayKey(now+7*day);
  const months=[...new Set(Array.from({length:9},(_,i)=>String(dayKey(now+(i-1)*day)).slice(0,6)))];
  heroCalendarNext=now+60000;
  const jobs=Object.entries(heroCalendarLeagues);
  const work=(async()=>{
    let succeeded=0,fixtures=0;
    const failures=[];
    for(let i=0;i<jobs.length;i+=6){
      await Promise.allSettled(jobs.slice(i,i+6).map(async([slug,id])=>{
        const records=new Map(), seen=new Set();
        let complete=true, usable=false;
        for(const month of months){
          let data;
          try {
            const url="https://site.api.espn.com/apis/site/v2/sports/soccer/"+slug+"/scoreboard?dates="+month+"&limit=1000";
            data=await getJsonRaw(url,6500);
            if(!Array.isArray(data?.events))throw Error("Missing events array");
            usable=true;
          } catch(error) {
            complete=false;
            failures.push({slug,month,error:String(error.message||error).slice(0,100)});
            continue;
          }
          for(const fixture of data.events){
          const start=Date.parse(fixture.date||fixture.competitions?.[0]?.date||"");
          if(!Number.isFinite(start)||fixture.status?.type?.completed||
             /cancel|postpon|abandon/i.test(fixture.status?.type?.name||""))continue;
          if(dayKey(start)<firstDay||dayKey(start)>lastDay)continue;
          const fixtureKey=String(fixture.id||calendarEventKeys(fixture).join(",")+":"+start);
          if(seen.has(fixtureKey))continue;seen.add(fixtureKey);
          for(const key of calendarEventKeys(fixture)){
            if(!records.has(key))records.set(key,[]);
            records.get(key).push({id,start,detail:fixtureDetailFields(fixture),order:(id===136||openFootballLeagues[id])?calendarHomeAway(fixture):null});
          }
          fixtures++;
          }
        }
        // Keep a previous good index when a refresh is incomplete.
        if(complete||usable&&!heroCalendarCache.has(slug)){
          heroCalendarCache.set(slug,{records,expires:Date.now()+6*60*60*1000});
        }
        if(complete&&usable)succeeded++;
      }));
    }
    heroCalendarNext=Date.now()+(succeeded===jobs.length?15*60*1000:3*60*1000);
    console.log("HERO_CALENDAR",JSON.stringify({succeeded,total:jobs.length,fixtures,months,failures:failures.slice(0,5),failureCount:failures.length}));
  })().finally(()=>{heroCalendarPending=null;});
  heroCalendarPending=work;return work;
}
function calendarHeroForEvent(event){
  return detailCalendarMatch(event)?.id??null;
}

 // Optional detail-only enrichment. Never fetch data or alter catalog/stream selection here.
function fixtureDetailFields(fixture){
  const c=fixture?.competitions?.[0]||{};
  const slug=typeof fixture?.season?.slug==="string"?fixture.season.slug.toLowerCase():"";
  const labels={"first-round":"Primo turno","second-round":"Secondo turno","third-round":"Terzo turno","fourth-round":"Quarto turno","fifth-round":"Quinto turno","sixth-round":"Sesto turno","league-phase":"Fase campionato","group-stage":"Fase a gironi","group-phase":"Fase a gironi","regular-season":"","round-of-64":"Trentaduesimi di finale","round-of-32":"Sedicesimi di finale","round-of-16":"Ottavi di finale","quarterfinals":"Quarti di finale","quarter-finals":"Quarti di finale","semifinals":"Semifinale","semi-finals":"Semifinale","final":"Finale","knockout-round-playoffs":"Play-off","third-place":"Finale 3º posto","third-place-match":"Finale 3º posto"};
  const note=typeof c.altGameNote==="string"?c.altGameNote.split(",").slice(1).join(",").trim():"";
  const group=note.match(/^Group\s+([A-Z][0-9]{0,2}|[0-9]{1,2})$/i);
  const title=typeof c.series?.title==="string"?c.series.title.trim().toLowerCase().replace(/\s+/g,"-"):"";
  const noteSlug=note.toLowerCase().replace(/\s+/g,"-");
  const phase=group?"Girone "+group[1].toUpperCase():(labels[slug]||labels[title]||labels[noteSlug]||"");
  const leg=c.leg?.value;
  const week=fixture?.week?.number;
  const knockout=[slug,title,noteSlug].some(x=>/^(?:round-of-|quarter|semi|knockout|(?:first|second|third|fourth|fifth|sixth)-round$)/.test(x));
  const round=Number.isInteger(week)&&week>=1&&week<=60&&!knockout&&!/finale|play-off/i.test(phase)?week:null;
  return {phase,round,leg:knockout&&(leg===1||leg===2)?leg:null,
    precise:fixture?.timeValid!==false&&c.timeValid!==false&&/T\d{2}:\d{2}/.test(String(fixture?.date||c.date||"")),
    state:fixture?.status?.type?.state||c.status?.type?.state||null};
}
function detailCalendarMatch(event){
  const sides=getMatchSides(cleanPosterText(event.name));
  if(sides.length!==2||sides.some(x=>unwanted(x)||isReserveTeamSide(x)))return null;
  const key=calendarPair(...sides.map(openFootballTeamKey));if(!key)return null;
  const explicit=heroCompetitionId(event.competition);
  const candidates=[...new Set((event.heroCompetitionIds||[]).filter(id=>heroLeagues[id]))];
  const league=explicit||(candidates.length===1?candidates[0]:null);
  const now=Date.now(),timings=(event.timings||[]).filter(t=>t&&timeVisible(t,now)&&Number.isFinite(t.start));
  // An undated provider event can be enriched only from a unique nearby
  // calendar fixture matching both canonical opponents. Never guess a date.
  const matches=new Map();
  for(const entry of heroCalendarCache.values()){
    if(entry.expires<now)continue;
    for(const row of entry.records.get(key)||[]){
      if(league&&league!==row.id)continue;
      // A single inconsistent provider must not veto an otherwise unique, corroborated fixture.
      // When precise kickoff evidence exists, require at least one such source to agree.
      const evidence=timings.some(t=>t.precise)?timings.filter(t=>t.precise):timings;
      if(evidence.length&&!evidence.some(t=>dayKey(t.start)===dayKey(row.start)&&(!t.precise||!row.detail?.precise||Math.abs(t.start-row.start)<=2*60*60*1000)))continue;
      if(!timings.length&&((row.detail?.precise?row.start<now-4*60*60*1000:dayKey(row.start)<dayKey(now))||dayKey(row.start)>dayKey(now+7*86400000)))continue;
      if(!league&&candidates.length>1&&!candidates.includes(row.id))continue;
      matches.set(row.id+":"+row.start,row);
    }
  }
  return matches.size===1?[...matches.values()][0]:null;
}
// The 2026/27 Coppa Italia senior competition is single-leg except its
// semifinals (Lega Serie A regulations, arts. 21.3.2-21.3.8).
// Do not infer the format of an unknown competition or phase.
function footballMatchFormat(row){
  const detail=row?.detail;
  if(!detail)return "";
  if(row.id===137&&Number.isFinite(row.start)&&openFootballSeason(row.start)==="2026-27"){
    if(["Turno preliminare","Primo turno","Secondo turno","Trentaduesimi di finale","Sedicesimi di finale","Ottavi di finale","Quarti di finale","Finale"].includes(detail.phase))return "Gara unica";
  }
  return detail.leg===1?"Andata":detail.leg===2?"Ritorno":"";
}
function footballDetailDescription(event,now=Date.now(),mobile=false){
  const fallback=event.description||"⚽ "+event.name;
  if((event.sport||"football")!=="football")return fallback;
  try{
    let row=detailCalendarMatch(event);
    // Do not publish calendar facts if independent league evidence contradicts an undated match.
    if(row&&!heroCompetitionId(event.competition)&&!(event.heroCompetitionIds||[]).length){
      const es=easySportsHeroForEvent(event,false);
      if(es&&es!==row.id)row=null;
    }
    const timings=(event.timings||[]).filter(t=>t&&timeVisible(t,now)&&Number.isFinite(t.start));
    const t=pickDisplayTiming(event,now);
    const consistent=t&&timings.every(x=>dayKey(x.start)===dayKey(t.start)&&(!x.precise||!t.precise||Math.abs(x.start-t.start)<=15*60*1000));
    // ESPN calendar time is preferred only for a uniquely matched fixture.
    const esTiming=row?.detail?.precise?null:easySportsDetailTiming(event);
    const providerTiming=consistent?t:null;
    // Prefer a confirmed kickoff to a date-only record from another source.
    const chosen=providerTiming?.precise?providerTiming:(esTiming?.precise?esTiming:providerTiming||esTiming);
    const usePreciseFallback=!!(row&&!row.detail?.precise&&chosen?.precise&&dayKey(chosen.start)===dayKey(row.start));
    const start=usePreciseFallback?chosen.start:row?.start??chosen?.start??null;
    const precise=row?.detail?.precise===true||usePreciseFallback||(!row&&chosen?.precise===true);
    const lines=[];
    if(Number.isFinite(start)){
      const date=new Intl.DateTimeFormat("it-IT",{timeZone:"Europe/Rome",weekday:"long",day:"numeric",month:"long",year:"numeric"}).format(start);
      lines.push(date.charAt(0).toUpperCase()+date.slice(1));
      lines.push(precise?"Calcio d'inizio: "+new Intl.DateTimeFormat("it-IT",{timeZone:"Europe/Rome",hour:"2-digit",minute:"2-digit",hourCycle:"h23"}).format(start):"Orario da confermare");
    }
    const d=row?.detail;
    const extra=supplementalMatchday(event,row,now,chosen);
    const round=d?.round||extra?.round;
    const stage=[d?.phase,round?round+"ª giornata":"",extra?.half||"",footballMatchFormat(row)].filter(Boolean).join(" · ");
    if(stage)lines.push(stage);
    // Show fixture facts only; cached status cannot guarantee real-time accuracy.
    return lines.length?lines.join(mobile?"\n":" · "):fallback;
  }catch{return fallback;}
}

const heroResolutionLog=new Map();
// Owner-only mobile HERO artwork. Unidentified clients retain the TV artwork,
// except generic OkHttp/Ktor native requests in the owner's test profile.
function mobileHeroPilot(req){
  if(req?.accessUid!=="owner")return false;
  const ua=String(req.headers["user-agent"]||"");
  const platform=String(req.headers["sec-ch-ua-platform"]||"");
  if(/webos|web0s|netcast|android[ -]?tv|google[ -]?tv|smart[ -]?tv|tizen|aft[bmst]|hbbtv/i.test(ua+" "+platform))return false;
  return req.headers["sec-ch-ua-mobile"]==="?1"||/iphone|ipad|ipod|android.*mobile|nuvio[ -]?mobile/i.test(ua)||/^(okhttp\/|ktor(?:[ /]|$))/i.test(ua);
}
const mobileHeroDir=require("path").join(__dirname,"assets","heroes-mobile");
function leagueHeroForEvent(event,catalogOnly=false,req=null){
  if((event.sport||"football")!=="football")return undefined;
  const explicit=heroCompetitionId(event.competition);
  const candidates=[...new Set((event.heroCompetitionIds||[]).filter(id=>heroLeagues[id]))];
  const direct=explicit || (candidates.length===1?candidates[0]:null);
  const fromCalendar=direct?null:calendarHeroForEvent(event);
  const fromEasySports=direct?null:easySportsHeroForEvent(event,!catalogOnly);
  const id=direct||(fromCalendar&&fromEasySports&&fromCalendar!==fromEasySports?null:fromCalendar||fromEasySports);
  const key=event.key||event.name;
  const signature=JSON.stringify([id,explicit,candidates,fromCalendar,fromEasySports]);
  if(!catalogOnly&&heroResolutionLog.get(key)!==signature){
    rememberBounded(heroResolutionLog,key,signature,300);
    console.log("HERO_MATCH",JSON.stringify({name:String(event.name||"").slice(0,120),competition:explicit,candidates,fromCalendar,fromEasySports,id:id||null,timings:(event.timings||[]).filter(t=>Number.isFinite(t?.start)).map(t=>({date:dayKey(t.start),precise:!!t.precise})),providers:(event.providers||[]).map(p=>p.source)}));
  }
  if(catalogOnly&&!curatedHeroIds.has(id))return undefined;
  if(mobileHeroIds.has(id)&&mobileHeroPilot(req))return ARTWORK_ORIGIN+(id===2?"/artwork/league-hero-mobile-v5/2.jpg":id===137?"/artwork/league-hero-mobile-v3/137.jpg":id===140?"/artwork/league-hero-mobile-v1/140.jpg":([61,135,136].includes(id)?"/artwork/league-hero-mobile-v4/":"/artwork/league-hero-mobile-v2/")+id+".jpg");
  // Only replaced HERO images receive a fresh public cache key.
  if((id===2||id===15||id===137)&&curatedHeroIds.has(id))return ARTWORK_ORIGIN+"/artwork/league-hero-v6/"+id+".jpg";
  return heroLeagues[id] ? ARTWORK_ORIGIN+"/artwork/league-hero-v"+(fastHeroIds.has(id)?5:curatedHeroIds.has(id)?4:2)+"/"+id+".jpg" : undefined;
}
function leagueHeroSvg(id,logo){
  const [name,base,accent]=heroLeagues[id];
  const href=logo?"data:image/png;base64,"+logo.toString("base64"):"";
  const logoMarkup=logo?
    '<image x="480" y="12" width="960" height="960" opacity=".045" xlink:href="'+href+'"/>'+
    '<image x="735" y="135" width="450" height="450" filter="url(#shadow)" xlink:href="'+href+'"/>':"";
  const titleY=logo?735:535;
  const titleSize=name.length>20?76:94;
  return Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="1920" height="1080" viewBox="0 0 1920 1080">'+
    '<defs><linearGradient id="bg" x2="1" y2="1"><stop stop-color="#0b101e"/><stop offset=".48" stop-color="'+base+'"/><stop offset="1" stop-color="#090c16"/></linearGradient>'+
    '<radialGradient id="halo"><stop stop-color="'+accent+'" stop-opacity=".38"/><stop offset=".55" stop-color="'+base+'" stop-opacity=".52"/><stop offset="1" stop-color="'+base+'" stop-opacity="0"/></radialGradient>'+
    '<radialGradient id="vignette"><stop offset=".5" stop-color="#050811" stop-opacity="0"/><stop offset="1" stop-color="#050811" stop-opacity=".7"/></radialGradient>'+
    '<linearGradient id="ribbon" x2="1" y2="1"><stop stop-color="'+accent+'" stop-opacity=".18"/><stop offset="1" stop-color="'+accent+'" stop-opacity="0"/></linearGradient>'+
    '<linearGradient id="line"><stop stop-color="'+accent+'" stop-opacity="0"/><stop offset=".5" stop-color="'+accent+'" stop-opacity=".9"/><stop offset="1" stop-color="'+accent+'" stop-opacity="0"/></linearGradient>'+
    '<filter id="shadow" x="-.35" y="-.35" width="1.7" height="1.7"><feGaussianBlur in="SourceAlpha" stdDeviation="13" result="blur"/><feOffset in="blur" dx="0" dy="13" result="offset"/><feFlood flood-color="#000000" flood-opacity=".65" result="ink"/><feComposite in="ink" in2="offset" operator="in" result="shadow"/><feMerge><feMergeNode in="shadow"/><feMergeNode in="SourceGraphic"/></feMerge></filter></defs>'+
    '<rect width="1920" height="1080" fill="url(#bg)"/>'+
    '<ellipse cx="960" cy="400" rx="760" ry="600" fill="url(#halo)"/>'+
    '<path d="M460 0H840L180 1080H0V790Z M1260 0H1470L1920 750V1080H1730Z" fill="url(#ribbon)"/>'+
    '<path d="M0 210L365 0 M1550 1080L1920 565" stroke="'+accent+'" stroke-opacity=".48" stroke-width="2"/>'+
    '<rect width="1920" height="1080" fill="url(#vignette)"/>'+logoMarkup+
    '<text x="960" y="'+(titleY+6)+'" text-anchor="middle" font-family="DejaVu Sans,sans-serif" font-size="'+titleSize+'" font-weight="700" fill="#060911" opacity=".75">'+xmlText(name)+'</text>'+
    '<text x="960" y="'+titleY+'" text-anchor="middle" font-family="DejaVu Sans,sans-serif" font-size="'+titleSize+'" font-weight="700" fill="#f7f8ff">'+xmlText(name)+'</text>'+
    '<rect x="755" y="'+(titleY+48)+'" width="410" height="6" rx="3" fill="'+accent+'"/>'+
    '<path d="M380 930H1540" stroke="url(#line)" stroke-width="2"/></svg>');
}
async function renderLeagueHero(id){
  const cached=leagueHeroCache.get(id);
  if(cached&&cached.expires>Date.now())return cached;
  if(leagueHeroInFlight.has(id))return leagueHeroInFlight.get(id);
  const work=scheduleArtwork(async()=>{
    let logo=null;
    try{
      const input=await downloadArtwork("https://media.api-sports.io/football/leagues/"+id+".png");
      const raw=await sharp(input,{limitInputPixels:4000000}).rotate().ensureAlpha().png().toBuffer();
      logo=await sharp(raw).trim({background:"#00000000",threshold:8})
        .resize(480,480,{fit:"contain",background:"#00000000"}).png().toBuffer();
    }catch{console.warn("League hero logo unavailable",id);}
    let buffer;
    try{
      buffer=await sharp(leagueHeroSvg(id,logo),{limitInputPixels:4000000}).jpeg({quality:90,chromaSubsampling:"4:4:4"}).toBuffer();
    }catch(e){
      if(!logo)throw e;
      logo=null;
      buffer=await sharp(leagueHeroSvg(id,null),{limitInputPixels:4000000}).jpeg({quality:88}).toBuffer();
    }
    const result={buffer,hasLogo:!!logo,expires:Date.now()+(logo?86400000:60000)};
    rememberBounded(leagueHeroCache,id,result,24);
    console.log("LEAGUE_HERO",JSON.stringify({id,logo:!!logo,bytes:buffer.length}));
    return result;
  }).finally(()=>leagueHeroInFlight.delete(id));
  leagueHeroInFlight.set(id,work);return work;
}
async function serveLeagueHero(req,res,id){
  if(!Object.prototype.hasOwnProperty.call(heroLeagues,id))return res.sendStatus(404);
  try{
    const result=await renderLeagueHero(id);
    res.set("Cache-Control",result.hasLogo?"public, max-age=3600":"public, max-age=30");
    return res.type("jpeg").send(result.buffer);
  }catch{res.set("Cache-Control","no-store");return res.sendStatus(503);}
}
app.get("/artwork/league-hero-v1/:id.jpg",(req,res)=>{
  if(!/^\d{1,4}$/.test(req.params.id))return res.sendStatus(404);
  return serveLeagueHero(req,res,Number(req.params.id));
});
app.get("/artwork/hero-preview-v2.jpg",(req,res)=>serveLeagueHero(req,res,135));


// Discover approved local HERO artwork by API-Football ID at startup.
// Existing v1-v3 URLs are preserved; new curated JPEGs use v4
// rather than previously cached artwork.
const curatedHeroIds=new Set();
try {
  const heroDir=require("path").join(__dirname,"assets","heroes-original");
  for(const entry of require("fs").readdirSync(heroDir,{withFileTypes:true})){
    if(!entry.isFile()||!/^\d{1,4}\.jpg$/.test(entry.name))continue;
    const id=Number(entry.name.slice(0,-4));
    if(Object.prototype.hasOwnProperty.call(heroLeagues,id))curatedHeroIds.add(id);
  }
}catch(err){
  console.warn("HERO_ASSET_DISCOVERY",err.code||"error");
}
// Optimized full-resolution copies are generated during the build, never on request.
const fastHeroDir=require("path").join(__dirname,"assets","heroes-tv");
const fastHeroIds=new Set();
try{
  for(const entry of require("fs").readdirSync(fastHeroDir,{withFileTypes:true})){
    if(!entry.isFile()||!/^\d{1,4}\.jpg$/.test(entry.name))continue;
    const id=Number(entry.name.slice(0,-4));
    if(curatedHeroIds.has(id))fastHeroIds.add(id);
  }
}catch(error){if(error.code!=="ENOENT")console.warn("HERO_FAST_DISCOVERY",error.code||"error");}
console.log("HERO_FAST_READY",JSON.stringify({optimized:fastHeroIds.size,originals:curatedHeroIds.size}));
const mobileHeroIds=new Set();
for(const id of curatedHeroIds){
 if(require("fs").existsSync(require("path").join(mobileHeroDir,id+".jpg")))mobileHeroIds.add(id);
}
console.log("HERO_MOBILE_READY",JSON.stringify({optimized:mobileHeroIds.size,originals:curatedHeroIds.size}));
function serveMobileHero(req,res,id){
 if(!curatedHeroIds.has(id))return res.sendStatus(404);
 const fallback=()=>{res.set("Cache-Control","no-store");return res.redirect(302,"/artwork/league-hero-v"+((id===2||id===15||id===137)?6:fastHeroIds.has(id)?5:4)+"/"+id+".jpg");};
 if(!mobileHeroIds.has(id))return fallback();
 return res.sendFile(require("path").join(mobileHeroDir,id+".jpg"),{maxAge:7*86400000},err=>{
   if(err&&!res.headersSent)return fallback();
 });
}
app.get("/artwork/league-hero-mobile-v5/2.jpg",(req,res)=>serveMobileHero(req,res,2));
app.get("/artwork/league-hero-mobile-v1/140.jpg",(req,res)=>serveMobileHero(req,res,140));
app.get("/artwork/league-hero-mobile-v3/137.jpg",(req,res)=>serveMobileHero(req,res,137));
app.get("/artwork/league-hero-mobile-v4/:id.jpg",(req,res)=>{
 if(!/^(?:61|135|136)$/.test(req.params.id))return res.sendStatus(404);
 return serveMobileHero(req,res,Number(req.params.id));
});
app.get("/artwork/league-hero-mobile-v2/:id.jpg",(req,res)=>{
 if(!/^\d{1,4}$/.test(req.params.id))return res.sendStatus(404);
 return serveMobileHero(req,res,Number(req.params.id));
});
app.get(["/artwork/league-hero-v5/:id.jpg","/artwork/league-hero-v6/:id.jpg"],(req,res)=>{
  if(!/^\d{1,4}$/.test(req.params.id))return res.sendStatus(404);
  const id=Number(req.params.id);
  if(req.path.startsWith("/artwork/league-hero-v6/")&&id!==2&&id!==15&&id!==137)return res.sendStatus(404);
  if(!curatedHeroIds.has(id))return res.sendStatus(404);
  const original=require("path").join(__dirname,"assets","heroes-original",id+".jpg");
  const fallback=()=>res.sendFile(original,{maxAge:7*86400000},err=>{
    if(err&&!res.headersSent){res.set("Cache-Control","no-store");return res.sendStatus(404);}
  });
  if(!fastHeroIds.has(id))return fallback();
  return res.sendFile(require("path").join(fastHeroDir,id+".jpg"),{maxAge:7*86400000},err=>{
    if(err&&!res.headersSent)return fallback();
  });
});
// New collection: versioned path invalidates all previously cached HERO images.
app.get("/artwork/league-hero-v4/:id.jpg",(req,res)=>{
 if(!/^\d{1,4}$/.test(req.params.id))return res.sendStatus(404);
 const id=Number(req.params.id);
 if(!curatedHeroIds.has(id))return res.sendStatus(404);
 const file=require("path").join(__dirname,"assets","heroes-original",id+".jpg");
 return res.sendFile(file,{maxAge:7*86400000},err=>{
  if(err&&!res.headersSent){res.set("Cache-Control","no-store");return res.sendStatus(404);}
 });
});
app.get("/artwork/league-hero-v3/:id.jpg",(req,res)=>{
 if(!/^\d{1,4}$/.test(req.params.id))return res.sendStatus(404);
 const id=Number(req.params.id);
 if(!Object.prototype.hasOwnProperty.call(heroLeagues,id))return res.sendStatus(404);
 const file=require("path").join(__dirname,"assets","heroes-original",id+".jpg");
 return res.sendFile(file,{maxAge:7*86400000},err=>{
  if(err&&!res.headersSent)return serveLeagueHero(req,res,id);
 });
});

app.get("/artwork/league-hero-v2/:id.jpg",(req,res)=>{
  if(!/^\d{1,4}$/.test(req.params.id))return res.sendStatus(404);
  const id=Number(req.params.id);
  if(!Object.prototype.hasOwnProperty.call(heroLeagues,id))return res.sendStatus(404);
  const file=require("path").join(__dirname,"assets","heroes-original",id+".jpg");
  res.sendFile(file,{maxAge:86400000,immutable:true},err=>{
    if(err&&!res.headersSent){console.warn("STATIC_HERO_FALLBACK",id);return serveLeagueHero(req,res,id);}
  });
});


// Isolated preview: no changes to live hero URLs, event metadata or catalog artwork.
async function premiumHeroLogo(kind,id){
  const bytes=await downloadArtwork("https://media.api-sports.io/football/"+kind+"/"+id+".png");
  const raw=await sharp(bytes,{limitInputPixels:4000000}).rotate().resize(500,500,{fit:"inside",withoutEnlargement:true}).ensureAlpha().raw().toBuffer({resolveWithObject:true});
  const {width:w,height:h}=raw.info,p=raw.data;
  // Remove only near-white pixels connected to the outside of an opaque image.
  // Never erase interior white elements of a crest.
  let hasAlpha=false;
  for(let i=3;i<p.length;i+=4)if(p[i]<32){hasAlpha=true;break;}
  if(!hasAlpha){
    const seen=new Uint8Array(w*h),queue=new Int32Array(w*h);let head=0,tail=0;
    function add(i){if(seen[i])return;seen[i]=1;const j=i*4;if(Math.min(p[j],p[j+1],p[j+2])<230||Math.max(p[j],p[j+1],p[j+2])-Math.min(p[j],p[j+1],p[j+2])>18)return;queue[tail++]=i;}
    for(let x=0;x<w;x++){add(x);add((h-1)*w+x);}
    for(let y=0;y<h;y++){add(y*w);add(y*w+w-1);}
    while(head<tail){const i=queue[head++];p[i*4+3]=0;const x=i%w,y=Math.floor(i/w);if(x>0)add(i-1);if(x<w-1)add(i+1);if(y>0)add(i-w);if(y<h-1)add(i+w);}
  }
  return sharp(p,{raw:{width:w,height:h,channels:4}}).png().toBuffer();
}
function premiumHeroSvg(id,league,home,away){
  const [name,base,accent]=heroLeagues[id];
  const image=(png,x,y,w,h,opacity=1,filter="")=>png?'<image x="'+x+'" y="'+y+'" width="'+w+'" height="'+h+'" opacity="'+opacity+'" preserveAspectRatio="xMidYMid meet" '+(filter?'filter="url(#'+filter+')" ':'')+'xlink:href="data:image/png;base64,'+png.toString("base64")+'"/>':"";
  const stands=Array.from({length:6},(_,i)=>'<path d="M0 '+(475+i*36)+' Q960 '+(760+i*16)+' 1920 '+(405+i*43)+'" stroke="#90c4ff" stroke-opacity="'+(.035+i*.006)+'" stroke-width="2" fill="none"/>').join("");
  const lights=Array.from({length:27},(_,i)=>{const x=1120+i*29,y=145-i*4.4;return '<circle cx="'+x+'" cy="'+y+'" r="4" fill="#ecf9ff" opacity=".8"/><circle cx="'+x+'" cy="'+y+'" r="11" fill="'+accent+'" opacity=".14"/>';}).join("");
  const fallback='<text x="1150" y="445" text-anchor="middle" fill="#f3f7ff" font-family="DejaVu Sans,sans-serif" font-size="'+(name.length>20?56:76)+'" font-weight="700">'+xmlText(name)+'</text>';
  return Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="1920" height="1080" viewBox="0 0 1920 1080">'+
    '<defs><linearGradient id="bg" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#030711"/><stop offset=".48" stop-color="#071527"/><stop offset=".8" stop-color="'+base+'"/><stop offset="1" stop-color="#020711"/></linearGradient>'+
    '<radialGradient id="halo"><stop stop-color="'+accent+'" stop-opacity=".32"/><stop offset=".5" stop-color="'+base+'" stop-opacity=".25"/><stop offset="1" stop-color="'+base+'" stop-opacity="0"/></radialGradient>'+
    '<linearGradient id="left"><stop stop-color="#020610" stop-opacity=".92"/><stop offset=".48" stop-color="#020610" stop-opacity=".45"/><stop offset=".82" stop-color="#020610" stop-opacity="0"/></linearGradient>'+
    '<linearGradient id="bottom" x1="0" y1="0" x2="0" y2="1"><stop stop-color="#040811" stop-opacity="0"/><stop offset="1" stop-color="#040811" stop-opacity=".88"/></linearGradient>'+
    '<linearGradient id="wave"><stop stop-color="'+base+'" stop-opacity="0"/><stop offset=".45" stop-color="'+base+'" stop-opacity=".85"/><stop offset=".76" stop-color="'+accent+'"/><stop offset="1" stop-color="'+accent+'" stop-opacity="0"/></linearGradient>'+
    '<filter id="blur"><feGaussianBlur stdDeviation="13"/></filter>'+
    '<filter id="crest" x="-.1" y="-.1" width="1.2" height="1.2"><feColorMatrix type="matrix" values=".4 .4 .2 0 .30 .4 .4 .2 0 .34 .4 .4 .2 0 .40 0 0 0 1 0"/></filter>'+
    '</defs><rect width="1920" height="1080" fill="url(#bg)"/><ellipse cx="1320" cy="370" rx="840" ry="650" fill="url(#halo)"/>'+
    '<path d="M0 460Q930 750 1920 390V790Q960 985 0 750Z" fill="#060d19" opacity=".42"/>'+stands+
    '<path d="M1060 182Q1550 35 1920 12" fill="none" stroke="'+accent+'" stroke-width="34" opacity=".19" filter="url(#blur)"/>'+lights+
    '<path d="M-50 790Q800 1050 1970 625L1970 830Q890 1095-50 850Z" fill="url(#wave)" opacity=".30"/>'+
    '<path d="M-40 760Q690 1080 1960 630" fill="none" stroke="'+accent+'" stroke-width="18" opacity=".32" filter="url(#blur)"/>'+
    '<path d="M-40 760Q690 1080 1960 630" fill="none" stroke="url(#wave)" stroke-width="3"/>'+
    '<path d="M-50 285Q610 -120 1250 120T1970 42" fill="none" stroke="url(#wave)" stroke-width="7" opacity=".85"/>'+
    '<path d="M-50 285Q610 -120 1250 120T1970 42" fill="none" stroke="'+accent+'" stroke-width="28" opacity=".18" filter="url(#blur)"/>'+
    image(home,80,85,720,720,.17,"crest")+image(away,1350,90,600,650,.22,"crest")+
    '<rect width="1920" height="1080" fill="url(#left)"/>'+
    '<ellipse cx="1140" cy="430" rx="350" ry="330" fill="url(#halo)"/>'+
    (league?image(league,890,160,510,510):fallback)+
    '<rect y="735" width="1920" height="345" fill="url(#bottom)"/></svg>');
}
let premiumPreviewCache=null,premiumPreviewPending=null;
app.get("/artwork/hero-preview-v3.jpg",async(req,res)=>{
  try{
    if(!premiumPreviewCache||premiumPreviewCache.expires<Date.now()){
      if(!premiumPreviewPending)premiumPreviewPending=scheduleArtwork(async()=>{
        const [league,home,away]=await Promise.all([premiumHeroLogo("leagues",135),premiumHeroLogo("teams",895),premiumHeroLogo("teams",496)].map(p=>p.catch(()=>null)));
        const buffer=await sharp(premiumHeroSvg(135,league,home,away),{limitInputPixels:4000000}).jpeg({quality:91,chromaSubsampling:"4:4:4"}).toBuffer();
        premiumPreviewCache={buffer,expires:Date.now()+(league&&home&&away?86400000:60000)};
        console.log("HERO_PREVIEW_V3",JSON.stringify({league:!!league,home:!!home,away:!!away,bytes:buffer.length}));
        return premiumPreviewCache;
      }).finally(()=>{premiumPreviewPending=null;});
      await premiumPreviewPending;
    }
    res.set("Cache-Control","public,max-age=60");return res.type("jpeg").send(premiumPreviewCache.buffer);
  }catch{res.set("Cache-Control","no-store");return res.sendStatus(503);}
});



// Photographic proof of concept, kept separate from production metadata.
// Stadium: Jorge Morales Piderit, Arena Corinthians 2.jpg, Wikimedia Commons, CC0.
const premiumStadiumUrl="https://thumb.wikimedia.org/wikipedia/commons/thumb/5/5c/Arena_Corinthians_2.jpg/1280px-Arena_Corinthians_2.jpg";
async function premiumPhotoSvg(league,home,away,stadium){
  const image=(png,x,y,w,h,opacity=1)=>png?'<image x="'+x+'" y="'+y+'" width="'+w+'" height="'+h+'" opacity="'+opacity+'" preserveAspectRatio="xMidYMid meet" xlink:href="data:image/png;base64,'+png.toString("base64")+'"/>':"";
  const bg='<image x="0" y="0" width="1920" height="1080" preserveAspectRatio="xMidYMid slice" xlink:href="data:image/jpeg;base64,'+stadium.toString("base64")+'"/>';
  return Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="1920" height="1080" viewBox="0 0 1920 1080">'+
    '<defs><linearGradient id="tint" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#020b21" stop-opacity=".85"/><stop offset=".48" stop-color="#041b42" stop-opacity=".66"/><stop offset="1" stop-color="#003a82" stop-opacity=".59"/></linearGradient>'+
    '<linearGradient id="left"><stop stop-color="#020711" stop-opacity=".8"/><stop offset=".55" stop-color="#020711" stop-opacity=".15"/><stop offset="1" stop-color="#020711" stop-opacity="0"/></linearGradient>'+
    '<linearGradient id="bottom" x1="0" y1="0" x2="0" y2="1"><stop stop-color="#020711" stop-opacity="0"/><stop offset="1" stop-color="#020711" stop-opacity=".95"/></linearGradient>'+
    '<radialGradient id="halo"><stop stop-color="#0079ff" stop-opacity=".5"/><stop offset=".5" stop-color="#075abd" stop-opacity=".19"/><stop offset="1" stop-color="#002b6b" stop-opacity="0"/></radialGradient>'+
    '<linearGradient id="ribbon"><stop stop-color="#005cce" stop-opacity="0"/><stop offset=".35" stop-color="#007aff" stop-opacity=".55"/><stop offset=".68" stop-color="#34ddff" stop-opacity=".8"/><stop offset="1" stop-color="#007aff" stop-opacity=".05"/></linearGradient>'+
    '<filter id="glow"><feGaussianBlur stdDeviation="10"/></filter></defs>'+
    '<rect width="1920" height="1080" fill="#030b19"/>'+bg+'<rect width="1920" height="1080" fill="url(#tint)"/>'+
    '<ellipse cx="1130" cy="400" rx="720" ry="560" fill="url(#halo)"/>'+
    '<rect width="1920" height="1080" fill="url(#left)"/>'+
    image(home,180,120,670,670,.28)+image(away,1330,100,530,650,.28)+
    '<path d="M-50 260Q550 -100 1220 115T1960 -30" fill="none" stroke="#009dff" stroke-width="31" opacity=".3" filter="url(#glow)"/>'+
    '<path d="M-50 260Q550 -100 1220 115T1960 -30" fill="none" stroke="url(#ribbon)" stroke-width="5"/>'+
    '<path d="M-80 810Q800 1130 1980 570L1980 710Q800 1160-80 900Z" fill="url(#ribbon)" opacity=".42"/>'+
    '<path d="M-80 810Q800 1130 1980 570" stroke="#00baff" stroke-width="23" opacity=".5" filter="url(#glow)" fill="none"/>'+
    '<path d="M-80 810Q800 1130 1980 570" stroke="url(#ribbon)" stroke-width="5" fill="none"/>'+
    '<rect y="730" width="1920" height="350" fill="url(#bottom)"/>'+
    '<ellipse cx="1120" cy="405" rx="345" ry="315" fill="url(#halo)"/>'+
    image(league,895,135,450,420)+
    '<text x="1120" y="610" text-anchor="middle" fill="#f3f8ff" font-family="DejaVu Sans,sans-serif" font-size="75" font-weight="700" letter-spacing="3">SERIE A</text>'+
    '<rect x="968" y="641" width="101" height="8" fill="#009549"/><rect x="1069" y="641" width="102" height="8" fill="#f5f6f7"/><rect x="1171" y="641" width="101" height="8" fill="#dd2036"/></svg>');
}
let premiumPhotoCache=null,premiumPhotoPending=null;
app.get("/artwork/hero-preview-v4.jpg",async(req,res)=>{
  try{
    if(!premiumPhotoCache){
      if(!premiumPhotoPending)premiumPhotoPending=scheduleArtwork(async()=>{
        const [rawLeague,home,away,photo]=await Promise.all([premiumHeroLogo("leagues",135),premiumHeroLogo("teams",895),premiumHeroLogo("teams",496),downloadArtwork(premiumStadiumUrl)]);
        // Crop the emblem above the original small dark wordmark; render the wordmark cleanly.
        const m=await sharp(rawLeague).metadata();
        const emblem=await sharp(rawLeague).extract({left:0,top:0,width:m.width,height:Math.max(1,Math.floor(m.height*.70))}).png().toBuffer();
        let league=emblem;
        try{league=await sharp(emblem).trim({background:"#00000000",threshold:12}).png().toBuffer();}catch{}
        const stadium=await sharp(photo,{limitInputPixels:12000000}).resize(1920,1080,{fit:"cover"}).grayscale().jpeg({quality:86}).toBuffer();
        const svg=await premiumPhotoSvg(league,home,away,stadium);
        premiumPhotoCache=await sharp(svg,{limitInputPixels:4000000}).jpeg({quality:92,chromaSubsampling:"4:4:4"}).toBuffer();
        console.log("HERO_PREVIEW_V4",JSON.stringify({photo:true,league:true,home:true,away:true,bytes:premiumPhotoCache.length}));
      }).finally(()=>{premiumPhotoPending=null;});
      await premiumPhotoPending;
    }
    res.set("Cache-Control","public,max-age=60");return res.type("jpeg").send(premiumPhotoCache);
  }catch(e){console.warn("HERO_PREVIEW_V4_FAILED",String(e.message||"error"));res.set("Cache-Control","no-store");return res.sendStatus(503);}
});

// Presentation only: keep provider event names, identity and routing unchanged.
function footballDisplayName(event){
  const name=event.name;
  if(event.sport!=="football"||typeof name!=="string")return name;
  const colon=name.indexOf(":");
  if(colon<0)return name;
  const prefix=name.slice(0,colon).trim(), rest=name.slice(colon+1).trim();
  if(!heroCompetitionId(prefix)||getMatchSides(cleanPosterText(rest)).length!==2)return name;
  return rest;
}

function eventToMeta(event) {
  const poster = artworkForMeta(event);

  return {

    id:
      `live_test:${encodeEventId(
        event.key
      )}`,

    type:
      "tv",

    name:
      footballDisplayName(event),

    poster,
    landscapePoster: event.landscapePoster || poster,

    posterShape: "poster",

    description:
      event.description ||
      `${event.sport==="tennis"?"🎾":event.sport==="motors"?"🏎️":"⚽"} ${event.name}`,

    releaseInfo:
      event.sport==="football"?undefined:(event.releaseInfo || undefined)
  };
}


/* =========================================================
   MANIFEST
========================================================= */

const manifest = {

  id:
    "community.stremio.live.football.test",

  version:
    "3.5.9",

  name:
    "Dado Live TV",

  description:
    "Calcio, Motori e Tennis",

  logo:
    "https://dado-live-tv.onrender.com/logo.png",

  resources: [
    "catalog",
    "meta",
    "stream"
  ],

  types: [
    "tv"
  ],

  catalogs: [
    {
      type:
        "tv",

      id:
        "live_football_v5",

      name:
        "🔴 LIVE Football ⚽"
    },
    {type:"tv",id:"live_sport_v1",name:"🔴 LIVE Sport"}
  ],

  behaviorHints: {configurable:true,configurationRequired:false},
  idPrefixes: [
    "live_test:"
  ]
};


/* =========================================================
   MANIFEST
========================================================= */

app.get(
  "/manifest.json",
  (req, res) => {

    res.json(manifest);
  }
);



const DEFAULT_SETTINGS=Object.freeze({
  catalogs:["football","sport"],sources:["sv","es","hf"],languages:[0,1,2,3],proxy:"all"
});
function safeSettings(value,legacy=false) {
  const v=value&&typeof value==="object"?value:{};
  const unique=(items,allowed)=>Array.isArray(items)?[...new Set(items.filter(x=>allowed.includes(x)))]:allowed.slice();
  const catalogs=unique(v.catalogs,DEFAULT_SETTINGS.catalogs);
  let sources=unique(v.sources,DEFAULT_SETTINGS.sources);
  const easyProxyURL=proxyURL(v.easyProxyURL),easyProxyPassword=easyProxyURL&&typeof v.easyProxyPassword==="string"?v.easyProxyPassword.slice(0,256):"";
  if(!legacy&&!easyProxyURL)sources=sources.filter(x=>x!=="es");
  if(!sources.length)sources=["sv","hf"];
  const languages=unique(v.languages,DEFAULT_SETTINGS.languages);
  return {easyProxyURL,easyProxyPassword,catalogs:catalogs.length?catalogs:DEFAULT_SETTINGS.catalogs.slice(),
    sources:sources.length?sources:DEFAULT_SETTINGS.sources.slice(),
    languages:[...languages,...DEFAULT_SETTINGS.languages.filter(x=>!languages.includes(x))],
    proxy:["all","direct","proxy"].includes(v.proxy)?v.proxy:"all"};
}
function requestSettings(req,res) {
  const config=req.dadoConfig;
  if(!config)accessDenied(res);
  return config;
}
app.use("/c/:settings",(req,res,next)=>{
 const config=req.accessConfig?safeSettings(req.accessConfig):null;if(!config)return accessDenied(res);
 const base=config.sources.includes("es")?personalBase(config.easyProxyURL,config.easyProxyPassword):null;
 if(config.sources.includes("es")&&!base)return res.status(503).json({error:"EasySports configuration unavailable"});
 req.dadoConfig=config;res.set("Cache-Control","no-store");
 const profile={base,sources:config.sources.slice(),key:selectedProfileKey(base,config.sources)};
 if(req.method==="GET"&&/^\/(?:manifest\.json$|catalog\/|meta\/|stream\/)/.test(req.path)){
   noteActiveProfile(req,config,profile);
   const started=Date.now(),kind=req.path==="/manifest.json"?"manifest":req.path.split("/")[1];
   res.once("finish",()=>console.log("[dado-perf]",kind,"status="+res.statusCode,"ms="+(Date.now()-started)));
 }
 scope.run(profile,next);
});
function eventAllowed(event,config) {
  const catalog=event.sport==="tennis"||event.sport==="motors"?"sport":"football";
  return config.catalogs.includes(catalog)&&event.providers.some(p=>config.sources.includes(p.source));
}
function configuredManifest(config) {
  return {...manifest,catalogs:manifest.catalogs.filter(c=>config.catalogs.includes(c.id==="live_football_v5"?"football":"sport"))};
}
function configuredStreamList(entries,config) {
  const sourceId=entry=>Object.keys(STREAM_SOURCE_RANK).find(k=>STREAM_SOURCE_RANK[k]===entry.sourceRank);
  const sorted=entries.filter(entry=>config.sources.includes(sourceId(entry))&&
    (config.proxy==="all"||(config.proxy==="proxy")===entry.proxy))
    .sort((a,b)=>config.languages.indexOf(a.rank)-config.languages.indexOf(b.rank)||
      config.sources.indexOf(sourceId(a))-config.sources.indexOf(sourceId(b)));
  const seen=new Set(),unique=[];
  for(const {stream} of sorted){
    const key=stream.url||stream.externalUrl||stream.ytId||JSON.stringify(stream);
    if(!seen.has(key)){seen.add(key);unique.push(stream);}
  }
  return unique;
}
app.get("/c/:settings/manifest.json",(req,res)=>{
  const config=requestSettings(req,res);
  if(config)res.json(configuredManifest(config));
});


function configurePage(config,previousToken="",showAdmin=false) {
  const publicConfig={...config,easyProxyPassword:""};
  // Only validated ASCII preference values are inserted into the script.
  return '<!doctype html><html lang="it"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Dado Live TV | Configurazione</title><style>'+
  ':root{color-scheme:dark;font-family:system-ui,sans-serif;background:#11131b;color:#f1f2f6}*{box-sizing:border-box}body{margin:0;padding:22px 16px 40px}main{max-width:560px;margin:auto}header{display:flex;align-items:center;gap:14px;margin-bottom:22px}header img{width:72px;height:72px;border-radius:15px}h1{font-size:25px;margin:0}h2{font-size:17px;margin:0 0 12px}p{line-height:1.5;color:#b5bac9;font-size:14px;margin:8px 0}section{background:#20232e;border:1px solid #343747;padding:17px;border-radius:15px;margin:12px 0}.line{display:flex;align-items:center;gap:10px;min-height:44px;border-bottom:1px solid #383b48}.line:last-child{border:0}.grow{flex:1}.rank{color:#aeb5c7;min-width:20px}input{accent-color:#36c981;width:20px;height:20px}button,select,a.action{font:inherit;border:1px solid #484d60;border-radius:9px;background:#2c303d;color:#fff;padding:8px 12px;cursor:pointer}button:disabled{opacity:.32;cursor:default}.disabled{opacity:.42}.field{width:100%;height:auto;padding:12px;margin:6px 0;background:#2c303d;border:1px solid #484d60;border-radius:9px;color:#fff;font:inherit}a.action{text-decoration:none;display:block;text-align:center}a.primary{background:#29bc75;color:#082519;font-weight:700;border:0;padding:14px}a.action[aria-disabled="true"]{opacity:.4;cursor:default}button.wide{width:100%;padding:12px;margin-top:8px}select{width:100%;padding:12px}a{color:#7eb5ff}.actions{display:grid;gap:9px;margin-top:20px}#status{min-height:22px;color:#a4e8c4;overflow-wrap:anywhere}small{color:#b5bac9}</style></head><body><main><header><img src="/logo.png" alt="Dado Live TV"><div><h1>Dado Live TV</h1><p>Configurazione personale · v3.5.8</p></div></header>'+
  (showAdmin?'<a class="action" href="/admin" style="margin-bottom:16px;padding:12px">🔐 Pannello amministratore</a>':'')+
  '<section><h2>Cataloghi nella Home</h2><div id="catalogs"></div></section>'+
  '<section><h2>EasyProxy · solo EasySports</h2><p>StremVerse e Highfly restano invariati. Inserisci un URL valido per abilitare EasySports.</p><label for="easyurl">URL EasyProxy</label><input class="field" id="easyurl" type="url" placeholder="http://IP:7860" autocomplete="off"><label for="easypass">Password API (facoltativa)</label><input class="field" id="easypass" type="password" autocomplete="new-password"><p id="proxystate"></p></section>'+
  '<section><h2>Fonti abilitate e priorità</h2><p>Seleziona le fonti che vuoi utilizzare. Le fonti disattivate non forniscono eventi o collegamenti. Usa le frecce per la priorità a parità di lingua. Mantieni almeno una fonte attiva.</p><div id="sources"></div></section>'+
  '<section><h2>Priorità delle lingue</h2><p>La prima lingua viene mostrata per prima nei risultati.</p><div id="languages"></div></section>'+
  '<section><h2>Proxy</h2><select id="proxy" aria-label="Filtro proxy"><option value="all">Tutti i collegamenti</option><option value="direct">Senza indicazione PROXY</option><option value="proxy">Solo PROXY riconosciuti</option></select><p>Il riconoscimento dipende dai metadati. Gli eventi terminati restano esclusi.</p></section>'+
  '<div class="actions"><a class="action primary" id="install" aria-disabled="true">Installa addon su Stremio</a><button class="wide" id="copy" disabled>Copia URL di installazione</button><button class="wide" id="reset">Ripristina impostazioni predefinite</button></div><p id="status" role="status"></p><p>Il collegamento viene preparato automaticamente dopo ogni modifica. Le impostazioni si applicano installando il nuovo URL. Non aggiungere una seconda copia: sostituisci quella precedente se necessario.</p></main>'+
  '<script>const defaults='+JSON.stringify(DEFAULT_SETTINGS)+';let config='+JSON.stringify(publicConfig).replace(/</g,"\\u003c")+';const previousToken='+JSON.stringify(previousToken)+';'+
  'const labels={football:"⚽ LIVE Football",sport:"🔴 LIVE Sport",sv:"StremVerse",es:"EasySports",hf:"Highfly",0:"🇮🇹 Italiano",1:"🇬🇧 Inglese",2:"🌍 Altre lingue",3:"❔ Lingua sconosciuta"};'+
  'const el=id=>document.getElementById(id);function row(parent,key,active,order,i,kind){const r=document.createElement("div");r.className="line";const locked=kind==="sources"&&key==="es"&&!validURL(config.easyProxyURL);if(locked)r.className+=" disabled";if(kind!=="languages"){const c=document.createElement("input");c.type="checkbox";c.checked=active;c.disabled=locked;c.setAttribute("aria-label",labels[key]);c.onchange=()=>{const list=config[kind];if(c.checked){if(!list.includes(key))list.push(key)}else if(list.length>1)config[kind]=list.filter(x=>x!==key);else el("status").textContent="Mantieni almeno una opzione attiva.";render()};r.append(c)}'+
  'const title=document.createElement("span");title.className="grow";title.textContent=(kind==="languages"||kind==="sources"&&active?String(i+1)+". ":"")+labels[key]+(locked?" · Non disponibile: configura EasyProxy":kind==="sources"?(active?" · Attiva":" · Disattivata"):"");r.append(title);if(order&&active){for(const d of [-1,1]){const b=document.createElement("button");b.textContent=d===-1?"↑":"↓";b.setAttribute("aria-label",(d===-1?"Sposta su ":"Sposta giù ")+labels[key]);b.disabled=i+d<0||i+d>=order.length;b.onclick=()=>{[order[i],order[i+d]]=[order[i+d],order[i]];render()};r.append(b)}}parent.append(r)}'+
  'function validURL(v){try{const u=new URL(v.trim());return ["http:","https:"].includes(u.protocol)&&!!u.hostname&&!u.username&&!u.password&&!u.search&&!u.hash&&u.pathname==="/"}catch{return false}}'+
  "\nlet readyURL=\"\",timer=null,revision=0,controller=null,lastPrepared=\"\",lastURL=\"\";\nfunction snapshot(){return JSON.stringify({...config,easyProxyPassword:el(\"easypass\").value,previousToken})}\nfunction setReady(url,message){readyURL=url;const link=el(\"install\");el(\"copy\").disabled=!url;link.setAttribute(\"aria-disabled\",url?\"false\":\"true\");if(url){link.href=url.replace(/^https:\\/\\//,\"stremio://\")}else{link.removeAttribute(\"href\")}el(\"status\").textContent=message}\nfunction schedule(){const current=++revision;clearTimeout(timer);if(controller){controller.abort();controller=null}setReady(\"\",\"Preparazione del collegamento…\");if(config.easyProxyURL&&!validURL(config.easyProxyURL)){setReady(\"\",\"Completa o cancella l indirizzo EasyProxy.\");return}const payload=snapshot();if(payload===lastPrepared&&lastURL){setReady(lastURL,\"Collegamento pronto.\");return}timer=setTimeout(()=>prepare(current,payload),700)}\nasync function prepare(current,payload){if(current!==revision)return;const local=new AbortController();controller=local;try{const r=await fetch(\"/configure/save\",{method:\"POST\",headers:{\"Content-Type\":\"application/json\"},body:payload,signal:local.signal,cache:\"no-store\"});const d=await r.json();if(current!==revision)return;if(!r.ok)throw Error(d.error||\"Errore di configurazione\");if(typeof d.url!==\"string\"||!/^https:\\/\\/dado-live-tv\\.onrender\\.com\\/c\\/[A-Za-z0-9_-]+\\/manifest\\.json$/.test(d.url))throw Error(\"Collegamento non valido\");lastPrepared=payload;lastURL=d.url;setReady(d.url,\"Collegamento pronto.\");}catch(e){if(current!==revision||e.name===\"AbortError\")return;setReady(\"\",\"Impossibile preparare il collegamento: \"+e.message+\". Modifica un impostazione per riprovare.\");}finally{if(controller===local)controller=null}}\nfunction render(){if(!validURL(config.easyProxyURL))config.sources=config.sources.filter(k=>k!==\"es\");if(!config.sources.length)config.sources=[\"sv\",\"hf\"];for(const k of [\"catalogs\",\"sources\",\"languages\"])el(k).replaceChildren();for(const k of defaults.catalogs)row(el(\"catalogs\"),k,config.catalogs.includes(k),null,0,\"catalogs\");config.sources.forEach((k,i)=>row(el(\"sources\"),k,true,config.sources,i,\"sources\"));defaults.sources.filter(k=>!config.sources.includes(k)).forEach(k=>row(el(\"sources\"),k,false,null,0,\"sources\"));config.languages.forEach((k,i)=>row(el(\"languages\"),k,true,config.languages,i,\"languages\"));el(\"proxy\").value=config.proxy;el(\"proxystate\").textContent=validURL(config.easyProxyURL)?\"Ora puoi selezionare EasySports.\":\"EasySports non selezionabile.\";schedule()}\nel(\"easyurl\").value=config.easyProxyURL||\"\";el(\"easyurl\").oninput=()=>{config.easyProxyURL=el(\"easyurl\").value;render()};el(\"easypass\").oninput=schedule;el(\"proxy\").onchange=()=>{config.proxy=el(\"proxy\").value;render()};el(\"reset\").onclick=()=>{config=JSON.parse(JSON.stringify(defaults));config.easyProxyURL=\"\";el(\"easyurl\").value=\"\";el(\"easypass\").value=\"\";render()};\nel(\"install\").onclick=e=>{if(!readyURL)e.preventDefault()};\nel(\"copy\").onclick=async()=>{if(!readyURL)return;const url=readyURL;try{await navigator.clipboard.writeText(url);if(readyURL===url)el(\"status\").textContent=\"URL copiato.\"}catch{if(readyURL===url)el(\"status\").textContent=url}};\nrender();\n"+"</script></body></html>";

}
app.get(["/configure","/c/:settings/configure"],(req,res)=>{
  const config=req.params.settings?requestSettings(req,res):safeSettings();if(!config)return;
  res.set("Cache-Control","no-store");res.set("Referrer-Policy","no-referrer");res.type("html").send(configurePage(config,req.params.settings||"",req.accessUid==="owner"||ownerSession(req)));
});

app.post("/configure/save",async(req,res)=>{
 res.set("Cache-Control","no-store");const v=req.body||{};
 if(typeof v.easyProxyURL==="string"&&v.easyProxyURL.trim()&&!proxyURL(v.easyProxyURL))return res.status(400).json({error:"URL EasyProxy non valido"});
 if(typeof v.easyProxyPassword==="string"&&v.easyProxyPassword.length>256)return res.status(400).json({error:"Password troppo lunga"});
 if(!sameOrigin(req)||!req.accessUid)return accessDenied(res);
 const envelope=privateEnvelope(v.previousToken),prior=envelope?.uid===req.accessUid?envelope.config:null,config=safeSettings(v);
 if(!config.easyProxyPassword&&prior?.easyProxyURL===config.easyProxyURL)config.easyProxyPassword=prior.easyProxyPassword||"";
 if(config.sources.includes("es")){
   const base=personalBase(config.easyProxyURL,config.easyProxyPassword);
   if(!base)return res.status(503).json({error:"Formato EasySports non riconosciuto; configurazione originale conservata"});
   try{const m=await getJsonRaw(base+"/manifest.json",6000);if(!Array.isArray(m.catalogs))throw Error("manifest");}catch{return res.status(502).json({error:"EasySports non ha accettato la configurazione"});}
 }
 try{res.json({url:"https://dado-live-tv.onrender.com/c/"+seal({kind:"addon-v1",uid:req.accessUid,config})+"/manifest.json"});}catch{res.status(503).json({error:"Salvataggio protetto non disponibile"});}
});
app.get("/debug/easyproxy-config",(req,res)=>{const t=proxyTemplate();res.set("Cache-Control","no-store");res.json({legacyConfigured:!!legacyEasySportsBase(),templateRecognized:!!(t||pipeTemplate()),passwordSupported:!!(t?.pw||pipeTemplate()),encryptionReady:!!encryptionKey(),schema:easySportsSchema()});});

/* =========================================================
   LOGO PERSONALIZZATO DADO LIVE TV
========================================================= */
app.get("/logo.png", (req, res) => {
  res.set("Cache-Control", "public, max-age=3600");
  res.type("png");
  res.sendFile(require("path").join(__dirname, "assets", "dado-live-tv.png"));
});

/* =========================================================
   CATALOGO
========================================================= */

app.get(
  ["/catalog/tv/live_football_v5.json","/c/:settings/catalog/tv/live_football_v5.json"],
  async (req, res) => {

    try {

      const config=requestSettings(req,res);if(!config)return;
      const events = config.catalogs.includes("football")?(await getCachedCatalog()).filter(e=>eventAllowed(e,config)):[];

      // Nuvio 1.5.4 separates landscapePoster from the HERO background.
      // Only local curated HERO assets are advertised here: no on-demand rendering
      // or additional network lookups on the catalog path.
      const metas=events.map(event=>{
        const meta=eventToMeta(event);
        const background=leagueHeroForEvent(event,true,req);
        return {...meta, description:footballDetailDescription(event,Date.now(),mobileHeroPilot(req)), ...(background ? {background} : {})};
      });
      res.json({metas});


    } catch (error) {

      console.error(
        "Catalog error:",
        error
      );


      res.json({
        metas: []
      });
    }
  }
);


/* =========================================================
   TROVA EVENTO
========================================================= */

function combineSportResults(results) {
  const kickoff=event=>pickDisplayTiming(event)?.start??Infinity;
  return results.flatMap(r=>r.status==="fulfilled"?r.value:[])
    .sort((a,b)=>kickoff(a)-kickoff(b)||a.name.localeCompare(b.name,"it"));
}
app.get(["/catalog/tv/live_sport_v1.json","/c/:settings/catalog/tv/live_sport_v1.json"],async(req,res)=>{
  const config=requestSettings(req,res);if(!config)return;
  if(!config.catalogs.includes("sport"))return res.json({metas:[]});
  const results=await Promise.allSettled(["motors","tennis"].map(getSportCatalog));
  res.json({metas:combineSportResults(results).filter(e=>eventAllowed(e,config)).map(eventToMeta)});
});
app.get("/debug/sports",async(req,res)=>{
  res.set("Cache-Control","no-store");
  const sports=["football","motors","tennis"];
  const results=await Promise.allSettled(sports.map(getSportCatalog));
  res.json(Object.fromEntries(sports.map((sport,i)=>[sport,results[i].status==="fulfilled"?{
    count:results[i].value.length,events:results[i].value.map(e=>({name:e.name,sources:e.providers.map(p=>p.source)}))
  }:{error:"Catalog unavailable"}])));
});

async function findEvent(id) {

  if (
    !id ||
    !id.startsWith("live_test:")
  ) {

    return null;
  }


  const key =
    decodeEventId(
      id.substring(10)
    );


  if (!key) {
    return null;
  }


  const sport=key.startsWith("tennis:")?"tennis":key.startsWith("motors:")?"motors":"football";
  const events=await getSportCatalog(sport);


  const exact=events.find(event=>event.key===key);
  if(exact)return exact;
  // Normalize old two-opponent IDs after an alias update without losing cached cards.
  if(sport==="football"&&!key.startsWith("reserve:")&&key.split("|").length===2){
    const migrated=calendarPair(...key.split("|").map(openFootballTeamKey));
    const matching=events.filter(event=>event.key===migrated);
    if(matching.length===1)return matching[0];
  }
  // Old cached football cards may still carry the previous key. Resolve
  // only an unambiguous match; never select a random fixture.
  const legacy=events.filter(event=>event.sport==="football"&&event.legacyKeys?.includes(key));
  return legacy.length===1?legacy[0]:null;
}


/* =========================================================
   META
========================================================= */

app.get(
  ["/meta/tv/:id.json","/c/:settings/meta/tv/:id.json"],
  async (req, res) => {

    try {

      const config=requestSettings(req,res);if(!config)return;
      const event = await findEvent(req.params.id);

      if (!event || !eventAllowed(event,config)) {

        return res
          .status(404)
          .json({
            error:
              "Event not found"
          });
      }


      // Resolve links while the selected live event's detail page opens.
      // Keep the 15-second stream TTL and share the same in-flight request.
      if(event.timings.some(t=>["current","live-undated","catalog-undated"].includes(timeDecision(t)))){
        const cacheId=profileKey()+":"+req.params.id;
        setImmediate(()=>getCachedStreams(cacheId,event).catch(()=>{}));
      }
      // A cold calendar refresh can briefly leave the first detail request without metadata.
      // Reuse the in-flight refresh, with a strict wait budget only on unresolved football details.
      if(event.sport==="football"&&!detailCalendarMatch(event)&&heroCalendarPending){
        let timer;
        try{await Promise.race([heroCalendarPending.catch(()=>{}),new Promise(resolve=>{timer=setTimeout(resolve,900);})]);}finally{clearTimeout(timer);}
      }
      res.json({

        meta: {
          ...eventToMeta(event),
          ...(event.sport==="football"?{description:footballDetailDescription(event,Date.now(),mobileHeroPilot(req))}:{}),
          // Resolve the full competition HERO in details, including non-curated fallbacks.
          background: leagueHeroForEvent(event,false,req)
        }
      });


    } catch (error) {

      console.error(
        "Meta error:",
        error
      );


      res.status(500).json({
        error:
          "Meta error"
      });
    }
  }
);


/* =========================================================
   STREAM DAL PROVIDER ORIGINALE
========================================================= */

// Language ranking uses provider metadata or recognizable channel labels,
// never a media probe. An inferred language is not a guarantee of audio.
const STREAM_SOURCE_RANK={sv:0,es:1,hf:2};
function streamText(v){
  return typeof v==="string"?v.normalize("NFKD").replace(/[\u0300-\u036f]/g,"").toLowerCase():"";
}
function streamLangTokens(v){
  if(Array.isArray(v))return v.flatMap(streamLangTokens);
  if(v&&typeof v==="object")return [v.code,v.language,v.name].flatMap(streamLangTokens);
  return streamText(v).split(/[,;|/+\s]+/).map(x=>x.split("-")[0]).filter(Boolean);
}
const STREAM_IT=new Set(["it","ita","italian","italiano","italiana","italien"]);
const STREAM_EN=new Set(["en","eng","english","inglese","anglais"]);
const STREAM_OTHER=new Set("es spa spanish espanol spagnolo fr fra fre french francais francese de deu ger german deutsch tedesco pt por portuguese portugues portoghese ar ara arabic arabo ru rus russian tr tur turkish nl nld dut dutch pl pol polish el ell gre greek zh zho chi chinese ja jpn japanese ko kor korean hi hin hindi ro ron rum romanian sv swe swedish da dan danish no nor norwegian cs ces cze czech sk slk slovak hu hun hungarian hr hrv croatian sr srp serbian bg bul bulgarian".split(" "));
// A fixture title/description can contain team flags and must never identify
// the language of a channel. Prefer fields explicitly describing that channel.
function streamChannelFields(stream) {
  const values=[stream.channelName,stream.channel,stream.name,stream.title];
  return values.map(v=>typeof v==="string"?v:typeof v?.name==="string"?v.name:"")
    .map(v=>v.trim()).filter(v=>v && !/\b(?:vs\.?|versus)\s|⚽|🏆/iu.test(v));
}
function countryFlagRank(value) {
  const flags=[...new Set(String(value||"").match(/[\u{1F1E6}-\u{1F1FF}]{2}/gu)||[])];
  if(flags.length!==1)return null;
  const flag=flags[0];
  if(flag==="🇮🇹")return {rank:0,label:"🇮🇹"};
  if(flag==="🇬🇧"||flag==="🇺🇸")return {rank:1,label:flag};
  return {rank:2,label:flag};
}
function cleanChannelName(value) {
  return String(value||"").replace(/[\u{1F1E6}-\u{1F1FF}]{2}/gu,"")
    .replace(/[\u{E0000}-\u{E007F}\uFE0F\u200D]/gu,"")
    .replace(/\[?\b(?:proxy|mediaflow|easyproxy|mfp)\b\]?/gi," ")
    .replace(/^[\s•|:–-]+|[\s•|:–-]+$/g,"").replace(/\s+/g," ").trim();
}
function displayChannel(stream) {
  const values=streamChannelFields(stream);
  return values.map(cleanChannelName).find(v=>v && !/^(?:stream|direct|link|easysports|highfly|stremverse|it|ita|en|eng)$/i.test(v))||"Canale non indicato";
}
function classifyStreamLanguage(stream){
  const explicit=[stream.audioLanguage,stream.audioLanguages,stream.language,stream.languages,
    stream.behaviorHints?.audioLanguage,stream.behaviorHints?.audioLanguages,stream.behaviorHints?.language,stream.behaviorHints?.languages].flatMap(streamLangTokens);
  if(explicit.some(x=>STREAM_IT.has(x)))return {rank:0,label:"🇮🇹"};
  if(explicit.some(x=>STREAM_EN.has(x)))return {rank:1,label:"🇬🇧"};
  if(explicit.some(x=>STREAM_OTHER.has(x)))return {rank:2,label:""};
  const fields=streamChannelFields(stream);
  // The first unambiguous channel flag wins, even if the match title
  // contains a different country. Never scan description for language.
  for(const field of fields){
    const flag=countryFlagRank(field);
    if(flag)return flag;
  }
  const original=[...fields,typeof stream.country==="string"?stream.country:""].join(" ");
  const t=streamText(original);
  if(/🇮🇹/.test(original)||/\b(?:italiano|italiana|italian|italia|italy)\b|\b(?:dazn|sky|rai|mediaset|prime video|sportitalia)\s*(?:sport\s*)?(?:it|ita)\b|(?:^|[\s[(|])(?:it|ita)(?=$|[\s\])|])|\b(?:rai\s*(?:1|2|3|sport)|sportitalia|canale\s*5|italia\s*1|sky\s*sport\s*(?:calcio|uno|arena|24)|sky\s*sport\s*25[1-9]|dazn\s*(?:1|2)\s*it)\b/.test(t))return {rank:0,label:"🇮🇹 IT"};
  if(/🇬🇧|🇺🇸/.test(original)||/\b(?:english|inglese|uk|usa|united kingdom|united states)\b|(?:^|[\s[(|])(?:en|eng)(?=$|[\s\])|])|\b(?:tnt sports|sky sports|bbc sport|premier sports|fox soccer plus|nbc sports)\b/.test(t))return {rank:1,label:"🇬🇧 EN"};
  if(/[\u{1F1E6}-\u{1F1FF}]{2}/u.test(original)||/\b(?:french|france|francais|francese|german|deutsch|germany|tedesco|spanish|espana|spain|espanol|spagnolo|portuguese|portugal|brasil|brazil|arabic|arabo|turkish|turco|turkey|poland|polish|romania|romanian|serbia|croatia|greece|malaysia|argentina|mexico|denmark|bulgaria|cyprus|israel|netherlands|hungary|slovakia|czech|switzerland)\b/.test(t))return {rank:2,label:""};
  return {rank:3,label:""};
}
function isProxyStream(stream){
  if(stream.proxy===true||stream.isProxy===true||stream.behaviorHints?.proxy===true||stream.behaviorHints?.isProxy===true)return true;
  const text=streamText([stream.name,stream.title,stream.description].filter(v=>typeof v==="string").join(" "));
  if(!/\b(?:no proxy|without proxy|senza proxy|non proxy|proxy free)\b/.test(text)&&/\b(?:proxy|mediaflow|easyproxy|mfp)\b/.test(text))return true;
  for(const value of [stream.url,stream.externalUrl]){
    if(typeof value!=="string")continue;
    // Inspect only the authority and path. No network requests or URL changes.
    const m=value.match(/^https?:\/\/([^/?#]+)([^?#]*)(?:\?([^#]*))?/i);
    if(!m)continue;
    const authority=m[1].toLowerCase(),path=m[2],query=m[3]||"";
    if(/(?:^|[.-])(?:mediaflow|easyproxy|proxy)(?:[.:-]|$)/i.test(authority)||
       /(?:^|\/)(?:proxy|mediaflow|easyproxy)(?:\/|$)/i.test(path)||
       (/\/(?:hls|stream)\/manifest\.m3u8$/i.test(path)&&/(?:^|&)(?:d|api_password)=/.test(query))||
       /^(?:localhost|127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+):7860$/i.test(authority))return true;
  }
  return false;
}
function labelStream(stream,source){
  const lang=classifyStreamLanguage(stream);
  const names={sv:"StremVerse",es:"EasySports",hf:"Highfly"};
  const channel=displayChannel(stream);
  const proxy=isProxyStream(stream);
  const label=lang.label.replace(/\s+(?:IT|EN)$/,"");
  const channelLabel=label==="🇮🇹"?channel.replace(/\s+(?:IT|ITA|ITALIA)$/i,""):label==="🇬🇧"?channel.replace(/\s+(?:UK|EN|ENG)$/i,""):channel;
  const name=[names[source]||source,proxy?"[PROXY]":"",label,channelLabel].filter(Boolean).join(" ");
  return {stream:{...stream,name},rank:lang.rank,sourceRank:STREAM_SOURCE_RANK[source]??99,proxy};
}
function sortStreamEntries(entries){
  return entries.slice().sort((a,b)=>a.rank-b.rank||a.sourceRank-b.sourceRank);
}

async function getStreams(provider) {
  let url;

  if (provider.source === "sv") {
    url = `${STREMVERSE}/stream/${encodeURIComponent(provider.type||"tv")}/${encodeURIComponent(provider.id)}.json`;
  } else if (provider.source === "hf") {
    url = `${HIGHFLY}/stream/${encodeURIComponent(provider.type||"sport")}/${encodeURIComponent(provider.id)}.json`;
  } else if (provider.source === "es") {
    const base = easySportsBase();
    if (!base || !provider.type) return [];
    url = `${base}/stream/${encodeURIComponent(provider.type)}/${encodeURIComponent(provider.id)}.json`;
  } else {
    return [];
  }

  const data = provider.source === "es" ? await getJsonRaw(url, 6000) : await getJson(url);
  return (data.streams || []).map(stream => labelStream(stream,provider.source));
}


/* =========================================================
   STREAM RESPONSE CACHE & SOURCE TIMING
========================================================= */

// A short cache avoids repeated link resolution during a playback retry.
// Do not cache signed live URLs for minutes: they can expire quickly.
const STREAM_CACHE_MS = 15 * 1000;
const STREAM_CACHE_MAX_ENTRIES = 80;
const streamCache = new Map();
const streamInFlight = new Map();
const streamTimings = {
  sv: { requests: 0, failures: 0, empty: 0, totalMs: 0, lastMs: 0 },
  hf: { requests: 0, failures: 0, empty: 0, totalMs: 0, lastMs: 0 },
  es: { requests: 0, failures: 0, empty: 0, totalMs: 0, lastMs: 0 }
};

function readCachedStreamEntry(id) {
  const cached = streamCache.get(id);
  if (!cached) return null;
  if (cached.expires > Date.now()) return cached;
  streamCache.delete(id);
  return null;
}
function readCachedStreams(id) {
  return readCachedStreamEntry(id)?.streams||null;
}

function recordStreamTiming(source, milliseconds, successful, count) {
  const timing = streamTimings[source];
  if (!timing) return;
  timing.requests += 1;
  timing.totalMs += milliseconds;
  timing.lastMs = milliseconds;
  if (!successful) timing.failures += 1;
  else if (count === 0) timing.empty += 1;
  console.log("[dado-perf] source",source,"ms="+milliseconds,"ok="+successful,"count="+count);
}

async function collectStreams(event) {
  // Keep all providers and their original Stremio stream objects intact.
  const results = await Promise.allSettled(
    event.providers.filter(provider=>sourceEnabled(provider.source)).map(async provider => {
      const started = Date.now();
      try {
        const streams = await getStreams(provider);
        recordStreamTiming(provider.source, Date.now() - started, true, streams.length);
        return streams;
      } catch (error) {
        recordStreamTiming(provider.source, Date.now() - started, false, 0);
        throw error;
      }
    })
  );

  // Cache raw ranked entries, so changing the order never loses duplicate alternatives.
  return results.flatMap(result=>result.status==="fulfilled"?result.value:[]);
}

async function getCachedStreams(id, event) {
  const cached = readCachedStreams(id);
  if (cached) return cached;
  if (streamInFlight.has(id)) return streamInFlight.get(id);

  const loading = collectStreams(event)
    .then(streams => {
      // Do not cache an empty list: an unavailable provider may recover.
      if (streams.length) {
        for (const [key, value] of streamCache) {
          if (value.expires <= Date.now()) streamCache.delete(key);
        }
        while (streamCache.size >= STREAM_CACHE_MAX_ENTRIES) {
          streamCache.delete(streamCache.keys().next().value);
        }
        streamCache.set(id, { expires: Date.now() + STREAM_CACHE_MS, streams, event });
      }
      return streams;
    })
    .finally(() => streamInFlight.delete(id));

  streamInFlight.set(id, loading);
  return loading;
}


/* =========================================================
   STREAM ROUTE
========================================================= */

app.get(["/stream/tv/:id.json","/c/:settings/stream/tv/:id.json"], async (req, res) => {
  try {
    // Fast path avoids even a catalog refresh for an immediate retry.
    const config=requestSettings(req,res);if(!config)return;
    const cacheId=profileKey()+":"+req.params.id;
    const cached=readCachedStreamEntry(cacheId);
    if(cached?.event&&eventAllowed(cached.event,config)&&cached.event.timings.some(t=>timeVisible(t))){
      recordStream(req,cached.event,cached.streams,config);
      return res.json({streams:configuredStreamList(cached.streams,config)});
    }
    const event=await findEvent(req.params.id);
    if(!event||!eventAllowed(event,config))return res.json({streams:[]});
    const entries=await getCachedStreams(cacheId,event);
    recordStream(req,event,entries,config);
    res.json({streams:configuredStreamList(entries,config)});
  } catch (error) {
    console.error("Stream error:", error);
    res.json({ streams: [] });
  }
});

// Measured time to obtain stream lists, NOT media buffering/playback times.
app.get("/debug/stream-performance", (req, res) => {
  const sources = {};
  for (const [name, stats] of Object.entries(streamTimings)) {
    sources[name] = {
      requests: stats.requests,
      failures: stats.failures,
      empty: stats.empty,
      averageResponseMs: stats.requests
        ? Math.round(stats.totalMs / stats.requests) : null,
      lastResponseMs: stats.requests ? stats.lastMs : null
    };
  }
  res.json({
    version: "3.1.0",
    note: "Metrics measure stream-link fetching, not playback start or buffering.",
    streamCacheSeconds: STREAM_CACHE_MS / 1000,
    cachedEvents: streamCache.size,
    easySportsConfigured: !!easySportsBase(),
    sources
  });
});


/* =========================================================
   DEBUG
========================================================= */

app.get(
  "/debug/catalog",
  async (req, res) => {

    try {

      const all =
        await getProviderEvents();

      const events =
        await getCachedCatalog();


      res.json({

        version:
          "PROVIDERS 3.0.0",

        raw:
          all.length,

        filtered:
          events.length,

        events:
  events.map(
    event => ({

      name:
        event.name,

      key:
        event.key,

      providers:
        event.providers
    })
  )
      });


    } catch (error) {

      res.status(500).json({
        error:
          String(error)
      });
    }
  }
);

// Inspect date interpretation without exposing upstream URLs or access tokens.
app.get("/debug/time-filter", async (req, res) => {
  res.set("Cache-Control","no-store");
  try {
    const now=Date.now(), all=await getProviderEvents();
    const events=all.filter(event=>event.name && wantedEvent(event.name)).map(event=>({
      name:event.name,source:event.source,
      start:event.timing.start===null?null:new Date(event.timing.start).toISOString(),
      precise:event.timing.precise,field:event.timing.field,
      decision:timeDecision(event.timing,now),visible:timeVisible(event.timing,now)
    }));
    res.json({now:new Date(now).toISOString(),timezone:MATCH_ZONE,events});
  }catch{res.status(502).json({error:"Provider catalogs unavailable"});}
});

/* =========================================================
   DEBUG FILTRO
========================================================= */

app.get(
  "/debug/filter",
  async (req, res) => {
    // Prevent a browser or intermediary from reusing an older diagnostic.
    res.set("Cache-Control", "no-store, no-cache, must-revalidate");
    try {
      const all = await getProviderEvents();
      const passed = all.filter(wantedProviderEvent);
      const excluded = all.filter(e => !wantedProviderEvent(e));

      res.json({
        versioneFiltro: "reserve-aware-20261019-v3",
        generatoAlle: new Date().toISOString(),
        autoTest: {
          "Inter vs Ajax II": wantedEvent("Inter vs Ajax II"),
          "Beitar Jerusalem vs Maccabi Tel Aviv": wantedEvent("Beitar Jerusalem vs Maccabi Tel Aviv"),
          "Ajax II vs De Graafschap": wantedEvent("Ajax II vs De Graafschap"),
          "PSV II vs Dordrecht": wantedEvent("PSV II vs Dordrecht"),
          "Juventus II vs Renate": wantedEvent("Juventus II vs Renate"),
          "Liga Portugal Betclic": wantedEvent("Liga Portugal Betclic")
        },
        totale: all.length,
        passati: passed.map(e => e.name),
        scartati: excluded.map(e => e.name),
        // Include original source and metadata only for the puzzling examples.
        eventiDaControllare: all
          .filter(e => /\b(bayern|ajax|psv|juventus|beitar|liga portugal)\b/i.test(e.name))
          .map(e => ({
            fonte: e.source,
            nome: e.name,
            ammessa: wantedProviderEvent(e),
            descrizione: String(e.description || "").slice(0, 220)
          })),
        riconosciutiComeIndesiderati: all
          .filter(e => unwanted(e.name))
          .map(e => e.name)
      });
    } catch (error) {
      res.status(500).json({error: String(error)});
    }
  }
);







/* =========================================================
   ROOT
========================================================= */

app.get(
  "/",
  (req, res) => {

    res.send(
      "Stremio LIVE Football - StremVerse + Highfly + optional EasySports"
    );
  }
);


/* =========================================================
   START
========================================================= */

app.get("/debug/catalog-performance",(req,res)=>{
  res.set("Cache-Control","no-store");
  res.json({...catalogPerformance,cache:{events:catalogCache.events.length,validUntil:catalogCache.expires?new Date(catalogCache.expires).toISOString():null,refreshing:!!catalogRefreshPromise,providerEntries:providerCatalogCache.size,artworkEntries:artworkCache.size,artworkActive,artworkQueued:artworkQueue.length}});
});

app.listen(
  PORT,
  () => {

    console.log(
      `LIVE Football 3.0.0 running on port ${PORT}`
    );
    console.log("EasySports schema diagnostic:",JSON.stringify(easySportsSchema()));
    (async()=>{try{
      const t=pipeTemplate();
      if(!t){console.log("EasySports compatibility check: template not recognized");return;}
      const rebuilt=buildPipeBase(t.fields[0],t.fields[1],t);
      if(!rebuilt){console.log("EasySports compatibility check: reconstruction failed");return;}
      const m=await getJsonRaw(rebuilt+"/manifest.json",6000);
      console.log("EasySports compatibility check:",JSON.stringify({manifestValid:Array.isArray(m.catalogs),catalogCount:Array.isArray(m.catalogs)?m.catalogs.length:0}));
    }catch{console.log("EasySports compatibility check: upstream request failed");}})();
    // Heroes are generated on demand; never block catalog startup.
    // Prepare the catalog as soon as the process starts, without blocking listen.
    getCachedCatalog().catch(()=>console.warn("Initial catalog refresh unavailable"));
  }
);
