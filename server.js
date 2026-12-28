import http from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { randomBytes, scryptSync, timingSafeEqual, createHash, randomUUID } from 'node:crypto';
import { readFileSync, mkdirSync } from 'node:fs';
import { resolve } from 'node:path';
const dataDir=resolve(process.env.DATA_DIR||'data');
mkdirSync(dataDir,{recursive:true});
const db=new DatabaseSync(resolve(dataDir,'library.sqlite'));
db.exec(`PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,name TEXT UNIQUE NOT NULL,salt TEXT NOT NULL,hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,uid TEXT NOT NULL,expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS books(id TEXT PRIMARY KEY,uid TEXT NOT NULL,title TEXT NOT NULL,author TEXT NOT NULL,type TEXT NOT NULL,content BLOB NOT NULL,color TEXT NOT NULL,fav INTEGER DEFAULT 0,started INTEGER DEFAULT 0,scroll REAL DEFAULT 0,created INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS books_uid ON books(uid);`);
const html=readFileSync(new URL('./index.html',import.meta.url));
const colors=['#476c59','#855845','#4c6378','#84653e','#6b5678','#426f70'];
const hash=x=>createHash('sha256').update(x).digest('hex');
const fail=(status,message)=>{throw Object.assign(new Error(message),{status})};
const send=(res,status,data)=>{res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'});res.end(JSON.stringify(data))};
async function body(req,limit){let size=0,parts=[];for await(const p of req){size+=p.length;if(size>limit)fail(413,'ফাইলের আকার সীমার বেশি।');parts.push(p)}return Buffer.concat(parts)}
async function json(req){try{return JSON.parse((await body(req,8192)).toString())}catch(e){if(e.status)throw e;fail(400,'তথ্য সঠিক নয়।')}}
const attempts=new Map();
function limitAuth(req){const ip=req.socket.remoteAddress;const now=Date.now();let a=attempts.get(ip);if(!a||now-a.time>600000){a={time:now,n:0};attempts.set(ip,a)}if(++a.n>40)fail(429,'কিছুক্ষণ পরে আবার চেষ্টা করুন।')}
setInterval(()=>{for(const [k,v] of attempts)if(Date.now()-v.time>600000)attempts.delete(k);db.prepare('DELETE FROM sessions WHERE expires < ?').run(Date.now())},60000).unref();
function cookie(res,token,max){res.setHeader('Set-Cookie',`pathagar=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${max}${process.env.COOKIE_SECURE==='true'?'; Secure':''}`)}
function session(req){const token=(req.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith('pathagar='))?.slice(9);if(!token)return null;return db.prepare('SELECT users.id,users.name FROM sessions JOIN users ON users.id=sessions.uid WHERE token=? AND expires>?').get(hash(token),Date.now())}
function login(res,uid){const token=randomBytes(32).toString('hex');db.prepare('INSERT INTO sessions VALUES(?,?,?)').run(hash(token),uid,Date.now()+604800000);cookie(res,token,604800)}
function seed(uid){const samples=[['ভোরের জানালা','পাঠাগার','ভোরের আলো জানালার কাচে এসে পড়ল। দূরের গাছগুলো ধীরে ধীরে স্পষ্ট হয়ে উঠছে।\n\nপ্রতিদিন কিছুটা সময় পড়ার জন্য তুলে রাখুন। এটি একটি নমুনা পাঠ্য।'],['পথের গল্প','পাঠাগার','একটি ছোট পথ গ্রামের পাশ দিয়ে চলে গেছে। পথের দুপাশে ঘাস, আর দূরে নদীর শান্ত জল।\n\nএটি একটি নমুনা পাঠ্য।']];for(const [i,[title,author,content]] of samples.entries())db.prepare('INSERT INTO books(id,uid,title,author,type,content,color,created) VALUES(?,?,?,?,?,?,?,?)').run(randomUUID(),uid,title,author,'txt',Buffer.from(content),colors[i],Date.now())}
const server=http.createServer(async(req,res)=>{
res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Referrer-Policy','same-origin');res.setHeader('X-Frame-Options','SAMEORIGIN');
try{
const url=new URL(req.url,'http://localhost');const path=url.pathname;
if(!['GET','HEAD'].includes(req.method)){const origin=req.headers.origin;if(origin){let host;try{host=new URL(origin).host}catch{fail(403,'অনুমতি নেই।')}if(host!==req.headers.host)fail(403,'অনুমতি নেই।')}if(req.headers['sec-fetch-site']==='cross-site')fail(403,'অনুমতি নেই।')}
if(path==='/'&&req.method==='GET'){res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-cache'});return res.end(html)}
if(path==='/api/me'&&req.method==='GET')return send(res,200,{user:session(req)?.name||null});
if(['/api/register','/api/login'].includes(path)&&req.method==='POST'){
limitAuth(req);const {name,password}=await json(req);const n=String(name||'').trim().toLowerCase();if(n.length<3||n.length>80||typeof password!=='string'||password.length<6||password.length>256)fail(400,'নাম ও কমপক্ষে ৬ অক্ষরের পাসওয়ার্ড দিন।');
if(path==='/api/register'){if(db.prepare('SELECT id FROM users WHERE name=?').get(n))fail(409,'এই নামটি ব্যবহৃত হয়েছে।');const id=randomUUID(),salt=randomBytes(16).toString('hex');db.prepare('INSERT INTO users VALUES(?,?,?,?)').run(id,n,salt,scryptSync(password,salt,64).toString('hex'));seed(id);login(res,id)}
else{const u=db.prepare('SELECT * FROM users WHERE name=?').get(n);const candidate=scryptSync(password,u?.salt||'invalid-user-salt',64);if(!u||!timingSafeEqual(candidate,Buffer.from(u.hash,'hex')))fail(401,'নাম বা পাসওয়ার্ড সঠিক নয়।');login(res,u.id)}
return send(res,200,{user:n})}
const u=session(req);if(!u)fail(401,'আগে লগইন করুন।');
if(path==='/api/logout'&&req.method==='POST'){const t=(req.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith('pathagar='))?.slice(9);if(t)db.prepare('DELETE FROM sessions WHERE token=?').run(hash(t));cookie(res,'',0);return send(res,200,{ok:true})}
if(path==='/api/books'&&req.method==='GET')return send(res,200,db.prepare('SELECT id,title,author,type,color,fav,started,scroll FROM books WHERE uid=? ORDER BY created DESC').all(u.id));
if(path==='/api/books'&&req.method==='POST'){
const title=(url.searchParams.get('title')||'').trim(),author=(url.searchParams.get('author')||'').trim(),type=url.searchParams.get('type');
if(!title||title.length>120||!author||author.length>100||!['pdf','txt'].includes(type))fail(400,'বইয়ের তথ্য সঠিক নয়।');
const content=await body(req,50*1024*1024);if(!content.length||(type==='pdf'&&!content.subarray(0,1024).includes(Buffer.from('%PDF-'))))fail(400,'সঠিক PDF বা TXT ফাইল দিন।');
const id=randomUUID();db.prepare('INSERT INTO books(id,uid,title,author,type,content,color,created) VALUES(?,?,?,?,?,?,?,?)').run(id,u.id,title,author,type,content,colors[Math.floor(Math.random()*colors.length)],Date.now());return send(res,201,{id})}
const match=path.match(/^\/api\/books\/([a-f0-9-]+)(\/content)?$/);
if(match){const b=db.prepare('SELECT id,type FROM books WHERE id=? AND uid=?').get(match[1],u.id);if(!b)fail(404,'বই পাওয়া যায়নি।');
if(match[2]&&req.method==='GET'){const row=db.prepare('SELECT content FROM books WHERE id=? AND uid=?').get(b.id,u.id);res.writeHead(200,{'Content-Type':b.type==='pdf'?'application/pdf':'text/plain; charset=utf-8','Cache-Control':'no-store'});return res.end(Buffer.from(row.content))}
if(!match[2]&&req.method==='DELETE'){db.prepare('DELETE FROM books WHERE id=? AND uid=?').run(b.id,u.id);return send(res,200,{ok:true})}
if(!match[2]&&req.method==='PATCH'){const v=await json(req);for(const k of ['fav','started'])if(typeof v[k]==='boolean')db.prepare(`UPDATE books SET ${k}=? WHERE id=? AND uid=?`).run(+v[k],b.id,u.id);if(Number.isFinite(v.scroll)&&v.scroll>=0)db.prepare('UPDATE books SET scroll=? WHERE id=? AND uid=?').run(v.scroll,b.id,u.id);return send(res,200,{ok:true})}}
fail(404,'পাওয়া যায়নি।')
}catch(e){if(!res.headersSent)send(res,e.status||500,{error:e.status?e.message:'সার্ভারে সমস্যা হয়েছে।'});else res.end()}
});
server.requestTimeout=120000;
server.listen(Number(process.env.PORT||3000),'0.0.0.0',()=>console.log('Pathagar listening on port '+(process.env.PORT||3000)));
