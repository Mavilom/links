const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const {promisify} = require('node:util');
const scrypt = promisify(crypto.scrypt);
const ROOT = fs.realpathSync(__dirname);
const PORT = Number(process.env.PORT || 10000);
const PROD = process.env.NODE_ENV === 'production';
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const rawPassword = process.env.ADMIN_PASSWORD || '';
const configured = rawPassword.length >= 12;
const salt = crypto.randomBytes(32);
const passwordHash = configured ? crypto.scryptSync(rawPassword, salt, 32) : null;
const userHash = crypto.createHash('sha256').update(ADMIN_USER).digest();
delete process.env.ADMIN_PASSWORD;
const sessions = new Map();
const attempts = new Map();
const TTL = 8 * 60 * 60 * 1000;
const COOKIE = PROD ? '__Host-avistar_session' : 'avistar_session';
const types = {'.html':'text/html; charset=utf-8','.css':'text/css; charset=utf-8','.js':'text/javascript; charset=utf-8','.json':'application/json; charset=utf-8','.png':'image/png','.jpg':'image/jpeg','.jpeg':'image/jpeg','.webp':'image/webp','.gif':'image/gif','.svg':'image/svg+xml','.ico':'image/x-icon','.pdf':'application/pdf','.woff':'font/woff','.woff2':'font/woff2','.txt':'text/plain; charset=utf-8','.mp4':'video/mp4'};
const headers = {'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY','Referrer-Policy':'no-referrer','Cross-Origin-Opener-Policy':'same-origin','X-Robots-Tag':'noindex, nofollow'};
const renderLogin = (message = '') => '<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Acesso administrativo | Wiki Avistar</title><style>*{box-sizing:border-box}body{margin:0;min-height:100dvh;display:grid;place-items:center;background:#101e2e;color:#eaf3fc;font:16px system-ui,sans-serif;padding:24px}main{max-width:420px;width:100%;background:#192a3d;border:1px solid #304960;border-radius:20px;padding:35px;box-shadow:0 20px 65px #0005}.brand{display:flex;align-items:center;gap:12px;color:#91caff;font-weight:700}.mark{display:grid;place-items:center;background:#2269b2;color:white;border-radius:12px;width:42px;height:42px;font-size:24px}h1{font-size:28px;letter-spacing:-.04em;margin:25px 0 8px}p{color:#adbfce;margin:0 0 22px;font-size:14px}label{display:block;font-size:14px;margin:18px 0 6px}input,button{width:100%;border:1px solid #46617a;border-radius:8px;padding:12px;background:#101e2e;color:#fff;font:inherit}button{margin-top:24px;background:#2675bc;border:0;font-weight:700;cursor:pointer}.alert{background:#49382a;color:#ffe7b2;border-radius:8px;padding:12px;margin-top:16px}footer{color:#adbfce;text-align:center;font-size:12px;margin-top:25px}</style></head><body><main><div class="brand"><span class="mark">A</span> AVISTAR</div><h1>Wiki Avistar</h1><p>Acesso exclusivo da administração.</p>' + (message ? '<div class="alert" role="status">'+message+'</div>':'') + '<form method="post" action="/auth/login"><label for="user">Usuário</label><input id="user" name="username" type="text" autocomplete="username" maxlength="128" required><label for="pass">Senha</label><input id="pass" name="password" type="password" autocomplete="current-password" maxlength="256" required><button type="submit">Entrar</button></form><footer>Avistar Rastreadores · Área restrita</footer></main></body></html>';
const logoutForm = '<form method="post" action="/auth/logout" style="position:fixed;bottom:16px;right:16px;z-index:9999;margin:0"><button style="font:600 14px system-ui;border:1px solid #315472;border-radius:9px;padding:10px 16px;background:#192a3d;color:white;cursor:pointer;box-shadow:0 3px 14px #0004">Sair</button></form>';
function send(res,status,body='',extra={}) { res.writeHead(status,{...headers,'Content-Type':'text/plain; charset=utf-8',...extra});res.end(body); }
function redirect(res,to,extra={}){send(res,303,'',{Location:to,...extra});}
function cookieVal(req){return (req.headers.cookie||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(COOKIE+'='))?.slice(COOKIE.length+1)||'';}
function active(req){const id=cookieVal(req),until=sessions.get(id);if(!until||until<Date.now()){sessions.delete(id);return false;}return true;}
function cookie(id,max){return COOKIE+'='+id+'; Path=/; HttpOnly; SameSite=Strict; Max-Age='+max+(PROD?'; Secure':'');}
function sameOrigin(req){const origin=req.headers.origin;if(!origin)return false;try{return new URL(origin).host===req.headers.host && (!PROD||new URL(origin).protocol==='https:');}catch{return false;}}
function hit(key,limit){const now=Date.now();let v=attempts.get(key);if(!v||now-v.start>=60000){v={start:now,count:0};attempts.set(key,v);}v.count++;return v.count<=limit;}
setInterval(()=>{const now=Date.now();for(const [k,v] of sessions)if(v<now)sessions.delete(k);for(const [k,v] of attempts)if(now-v.start>=60000)attempts.delete(k);},60000).unref();
async function body(req){let n=0;const chunks=[];for await(const c of req){n+=c.length;if(n>4096)throw new Error('body too large');chunks.push(c);}return new URLSearchParams(Buffer.concat(chunks).toString());}
const server=http.createServer(async(req,res)=>{
  try{
    const u=new URL(req.url,'http://localhost');const p=u.pathname;
    if(p==='/healthz'&&req.method==='GET')return send(res,200,'OK');
    if(p==='/login'&&req.method==='GET'){if(active(req))return redirect(res,'/wiki-avistar.html');return send(res,200,renderLogin(configured?'':'Acesso administrativo ainda não configurado.'),{'Content-Type':'text/html; charset=utf-8'});}
    if(p==='/auth/login'&&req.method==='POST'){
      if(!sameOrigin(req))return send(res,403,'Origem inválida.');
      if(!configured)return send(res,503,renderLogin('Defina a senha administrativa no painel do servidor.'),{'Content-Type':'text/html; charset=utf-8'});
      const ip=req.socket.remoteAddress||'unknown';
      if(!hit('global',12)||!hit('ip:'+ip,6))return send(res,429,renderLogin('Muitas tentativas. Aguarde um minuto.'),{'Content-Type':'text/html; charset=utf-8','Retry-After':'60'});
      const form=await body(req);const user=form.get('username')||'',pass=form.get('password')||'';
      if(user.length>128||pass.length>256)return send(res,400,'Dados inválidos.');
      const test=await scrypt(pass,salt,32),name=crypto.createHash('sha256').update(user).digest();
      if(!crypto.timingSafeEqual(test,passwordHash)||!crypto.timingSafeEqual(name,userHash))return send(res,401,renderLogin('Usuário ou senha inválidos.'),{'Content-Type':'text/html; charset=utf-8'});
      sessions.delete(cookieVal(req));if(sessions.size>200)sessions.delete(sessions.keys().next().value);
      const token=crypto.randomBytes(32).toString('base64url');sessions.set(token,Date.now()+TTL);
      return redirect(res,'/wiki-avistar.html',{'Set-Cookie':cookie(token,TTL/1000)});
    }
    if(p==='/auth/logout'&&req.method==='POST'){if(!sameOrigin(req))return send(res,403,'Origem inválida.');sessions.delete(cookieVal(req));return redirect(res,'/login',{'Set-Cookie':cookie('',0)});}
    if(!active(req))return redirect(res,'/login');
    if(!['GET','HEAD'].includes(req.method))return send(res,405,'Método inválido.');
    const requested=p==='/'?'/wiki-avistar.html':decodeURIComponent(p);
    const parts=requested.split('/').filter(Boolean);
    if(parts.some(s=>s.startsWith('.')||s.includes('\\')||s.includes('\0')))return send(res,404,'Não encontrado.');
    const type=types[path.extname(requested).toLowerCase()];
    if(!type)return send(res,404,'Não encontrado.');
    let file;try{file=fs.realpathSync(path.join(ROOT,...parts));}catch{return send(res,404,'Não encontrado.');}
    if(!file.startsWith(ROOT+path.sep)||!fs.statSync(file).isFile())return send(res,404,'Não encontrado.');
    if(req.method==='HEAD')return send(res,200,'',{'Content-Type':type});
    if(path.extname(file)==='.html'){const html=fs.readFileSync(file,'utf8').replace(/<\/body>/i,logoutForm+'</body>');return send(res,200,html,{'Content-Type':type});}
    res.writeHead(200,{...headers,'Content-Type':type,'Content-Length':fs.statSync(file).size});fs.createReadStream(file).on('error',()=>res.destroy()).pipe(res);
  }catch(err){if(!res.headersSent)send(res,400,'Solicitação inválida.');else res.destroy();}
});
server.listen(PORT,'0.0.0.0',()=>console.log('Wiki Avistar: servidor iniciado.'));
process.on('SIGTERM',()=>server.close(()=>process.exit(0)));
