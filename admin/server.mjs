import http from 'node:http';
import { randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';

const port = Number(process.env.PORT || 10000);
const owner = process.env.ADMIN_USERNAME || '';
const password = process.env.ADMIN_PASSWORD || '';
const ready = owner.length >= 3 && password.length >= 12;
const salt = randomBytes(32);
const digest = scryptSync(ready ? password : randomBytes(32), salt, 64);
const token = process.env.GITHUB_TOKEN || '';
const repo = process.env.GITHUB_REPO || 'dizzysoftware/advent-calendar';
const branch = process.env.GITHUB_BRANCH || 'advent-calendar';
const path = 'advent/index.html';
const template = readFileSync(new URL('./editor.html', import.meta.url), 'utf8');
const sessions = new Map(), attempts = new Map();
let globalAttempts = [];
let publishing = false;
const MAX = 24 * 1024 * 1024;
const secure = process.env.NODE_ENV !== 'test';
const cookie = (value,age) => 'admin_session='+value+'; Path=/; HttpOnly; SameSite=Strict; Max-Age='+age+(secure?'; Secure':'');
const same = (a,b) => JSON.stringify(a??null)===JSON.stringify(b??null);
const safeJSON = value => JSON.stringify(value).replace(/</g,'\\u003c');
function scriptData(source,id) {
 const m=source.match(new RegExp('<script[^>]*id="'+id+'"[^>]*>([\\s\\S]*?)<\\/script>'));
 if(!m) throw Error('missing data');
 return JSON.parse(m[1]);
}
function setData(source,id,value) {
 const re=new RegExp('(<script[^>]*id="'+id+'"[^>]*>)[\\s\\S]*?(<\\/script>)');
 if(!re.test(source)) throw Error('missing data');
 return source.replace(re,(_,a,b)=>a+safeJSON(value)+b);
}
function security(res) {
 res.setHeader('Cache-Control','no-store, private');
 res.setHeader('X-Content-Type-Options','nosniff');
 res.setHeader('X-Frame-Options','DENY');
 res.setHeader('Referrer-Policy','no-referrer');
 res.setHeader('X-Robots-Tag','noindex, nofollow');
 res.setHeader('Permissions-Policy','camera=(), microphone=(), geolocation=()');
 res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' https://api.drand.sh https://api2.drand.sh https://api3.drand.sh https://drand.cloudflare.com https://api.drand.cloudflare.com; frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'");
}
function respond(res,status,body,type='text/plain; charset=utf-8') {
 security(res);res.writeHead(status,{'Content-Type':type});res.end(body);
}
function json(res,status,body){respond(res,status,JSON.stringify(body),'application/json; charset=utf-8')}
function redirect(res,url){security(res);res.writeHead(303,{Location:url});res.end()}
function sessionId(req){return (req.headers.cookie||'').match(/(?:^|;\s*)admin_session=([a-f0-9]{64})(?:;|$)/)?.[1]}
function logged(req){const id=sessionId(req),until=sessions.get(id);if(!until||until<Date.now()){sessions.delete(id);return false}return true}
function originOK(req){
 if(req.headers['sec-fetch-site'] && req.headers['sec-fetch-site']!=='same-origin')return false;
 const origin=req.headers.origin;
 if(!origin)return false;
 const expected=process.env.RENDER_EXTERNAL_URL || (secure?'https://':'http://')+req.headers.host;
 return origin===expected;
}
async function body(req,limit) {
 const parts=[];let total=0;
 for await(const part of req){total+=part.length;if(total>limit){throw Object.assign(Error('size'),{status:413})}parts.push(part)}
 return Buffer.concat(parts).toString('utf8');
}
function loginPage(error=''){
 const configured=ready;
 return `<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>Happy January · Вход</title><style>
 *{box-sizing:border-box}body{margin:0;min-height:100dvh;display:grid;place-items:center;padding:24px;background:radial-gradient(ellipse at 20% 5%,#f1dfbf 0,transparent 55%),#fff8eb;color:#602038;font-family:Georgia,serif}.panel{width:min(100%,390px);border:1px solid #bc9c69;border-radius:160px 160px 20px 20px;padding:52px 25px 30px;background:linear-gradient(160deg,#fffdf5,#f4e3c9);box-shadow:0 12px 50px #70432219;text-align:center}.star{font-size:28px;color:#b38a45}h1{font-size:33px;font-weight:400;margin:12px 0 8px}p{font-size:15px;line-height:1.55;color:#745850;margin:10px 0 20px}form{display:grid;gap:12px;text-align:left}label{font:500 13px system-ui;color:#654338}input{width:100%;margin-top:5px;border:1px solid #ccb48c;border-radius:10px;background:#fffdf7;padding:13px;font:16px system-ui;color:#612137}button{border:0;border-radius:12px;padding:14px;font:600 15px system-ui;color:#fff4db;background:#771f39;cursor:pointer;margin-top:8px}a{color:#7b263e;font:13px system-ui;text-decoration:none}.error{color:#92223a;font:13px system-ui}</style></head><body><main class="panel"><div class="star" aria-hidden="true">✦</div><h1>Happy January</h1><p>Личный редактор</p>${configured?`<form method="post" action="/login"><label>Логин<input name="username" autocomplete="username" required maxlength="100"></label><label>Пароль<input name="password" type="password" autocomplete="current-password" required maxlength="256"></label><button>Войти</button></form>`:'<p>Владелец ещё не настроил доступ. Вход закрыт.</p>'}${error?'<p class="error">'+error+'</p>':''}</main></body></html>`;
}
async function github(endpoint,opts={}){
 if(!token)throw Object.assign(Error('not configured'),{status:503});
 const response=await fetch('https://api.github.com/repos/'+repo+endpoint,{...opts,headers:{Accept:'application/vnd.github+json',Authorization:'Bearer '+token,'Content-Type':'application/json','User-Agent':'happy-january-admin'},redirect:'error',signal:AbortSignal.timeout(45000)});
 if(!response.ok)throw Object.assign(Error('github'),{status:response.status===409?409:502});
 return response.json();
}
async function remote(){
 const meta=await github('/contents/'+path+'?ref='+encodeURIComponent(branch));
 const blob=meta.content?meta:await github('/git/blobs/'+meta.sha);
 return {source:Buffer.from(blob.content,'base64').toString('utf8'),sha:meta.sha};
}
function validateRecord(record,month){
 if(!record || !/^([1-9]|[12][0-9]|3[01])$/.test(String(record.day)))return false;
 if(record.sealed==null)return true;
 if(month==='2027-01')return typeof record.sealed==='string' && record.sealed.length<=MAX && record.sealed.startsWith('-----BEGIN');
 const item=record.sealed;
 return item && Array.isArray(item.images) && item.images.length<=40 && item.images.every(x=>typeof x==='string'&&/^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(x)&&x.length<=360000) && typeof item.caption==='string'&&item.caption.length<=700;
}
const server=http.createServer(async(req,res)=>{
 try{
  const url=new URL(req.url,'http://localhost'),route=url.pathname;
  if(route==='/healthz'&&req.method==='GET')return respond(res,200,'ok');
  if(route==='/login'&&req.method==='POST'){
   if(!ready)return respond(res,503,loginPage(),'text/html; charset=utf-8');
   if(!originOK(req))return respond(res,403,'Forbidden');
   const now=Date.now(),ip=String(req.headers['x-forwarded-for']||req.socket.remoteAddress||'').split(',').pop().trim();
   globalAttempts=globalAttempts.filter(t=>now-t<300000);
   for(const [key,value] of attempts)if(now-value.time>300000)attempts.delete(key);
   const state=attempts.get(ip)||{time:now,count:0};
   if(state.count>=6||globalAttempts.length>=70)return respond(res,429,loginPage('Слишком много попыток. Попробуй через 5 минут.'),'text/html; charset=utf-8');
   state.count++;attempts.set(ip,state);globalAttempts.push(now);
   const form=new URLSearchParams(await body(req,4096));
   const user=form.get('username')||'',pass=form.get('password')||'';
   if(pass.length>256||user.length>100)return respond(res,401,loginPage('Неверный логин или пароль.'),'text/html; charset=utf-8');
   const ok=timingSafeEqual(scryptSync(pass,salt,64),digest)&&user===owner;
   if(!ok)return respond(res,401,loginPage('Неверный логин или пароль.'),'text/html; charset=utf-8');
   attempts.delete(ip);for(const [id,until] of sessions)if(until<now)sessions.delete(id);
   const id=randomBytes(32).toString('hex');sessions.set(id,now+8*3600000);
   res.setHeader('Set-Cookie',cookie(id,8*3600));return redirect(res,'/editor#edit');
  }
  if(route==='/logout'&&req.method==='GET'){sessions.delete(sessionId(req));res.setHeader('Set-Cookie',cookie('',0));return redirect(res,'/')}
  if(route==='/'&&req.method==='GET'){if(logged(req))return redirect(res,'/editor#edit');return respond(res,200,loginPage(),'text/html; charset=utf-8')}
  if(!logged(req)){if(route.startsWith('/api/'))return json(res,401,{error:'auth'});return redirect(res,'/')}
  if(route==='/editor'&&req.method==='GET'){
   let page=template;
   if(token){try{const current=await remote();for(const id of ['data','demo-data'])page=setData(page,id,scriptData(current.source,id))}catch{return respond(res,503,'Не удалось загрузить календарь. Попробуй обновить страницу.')}}
   return respond(res,200,page,'text/html; charset=utf-8');
  }
  if(route==='/api/status'&&req.method==='GET')return json(res,200,{configured:!!token});
  if(route==='/api/publish'&&req.method==='POST'){
   if(!originOK(req))return json(res,403,{error:'origin'});
   if(!token)return json(res,503,{error:'not configured'});
   if(publishing)return json(res,409,{error:'busy'});
   publishing=true;
   try{
    const data=JSON.parse(await body(req,MAX));
    if(!['2027-01','2026-12'].includes(data.month)||!Array.isArray(data.records)||data.records.length<1||data.records.length>31||!data.records.every(r=>validateRecord(r,data.month)))return json(res,400,{error:'invalid data'});
    const current=await remote(),id=data.month==='2027-01'?'data':'demo-data',days=scriptData(current.source,id);
    for(const r of data.records){if(!same(days[r.day],r.base)&&!same(days[r.day],r.sealed))return json(res,409,{error:'conflict'});if(r.sealed==null)delete days[r.day];else days[r.day]=r.sealed}
    const updated=setData(current.source,id,days);if(Buffer.byteLength(updated)>MAX)return json(res,413,{error:'size'});
    await github('/contents/'+path,{method:'PUT',body:JSON.stringify({message:'Update '+data.month+' calendar photos',content:Buffer.from(updated).toString('base64'),sha:current.sha,branch})});
    return json(res,200,{ok:true});
   }finally{publishing=false}
  }
  return respond(res,404,'Not found');
 }catch(err){
  if(res.headersSent){res.end();return}
  if(req.url.startsWith('/api/'))return json(res,err.status||500,{error:err.status===413?'size':err.status===409?'conflict':'server'});
  return respond(res,err.status||500,'Не удалось выполнить запрос.');
 }
});
server.listen(port,'0.0.0.0');
