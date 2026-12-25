const express=require('express'),{Pool}=require('pg'),crypto=require('crypto'),path=require('path');
const E=process.env,db=new Pool({connectionString:E.DATABASE_URL,ssl:/rlwy\.net/.test(E.DATABASE_URL||'')?{rejectUnauthorized:false}:false});
const q=(s,a=[])=>db.query(s,a),one=async(s,a)=>(await q(s,a)).rows[0];
const now=()=>Date.now(),rnd=()=>crypto.randomBytes(24).toString('hex'),sleep=ms=>new Promise(r=>setTimeout(r,ms));
const hash=(pw,salt)=>new Promise((ok,no)=>crypto.scrypt(pw,salt,32,(e,k)=>e?no(e):ok(k.toString('hex'))));
const tg=(m,b)=>fetch(`https://api.telegram.org/bot${E.BOT_TOKEN}/${m}`,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(b)}).then(r=>r.json());
const strip=m=>m&&m.inline_keyboard?{inline_keyboard:m.inline_keyboard.map(r=>r.map(({style,...b})=>b))}:m;
const tgs=async(m,b)=>{const r=await tg(m,b);return !r.ok&&b.reply_markup&&!/not modified/i.test(r.description||'')?tg(m,{...b,reply_markup:strip(b.reply_markup)}):r};
const SCHEMA=`
CREATE TABLE IF NOT EXISTS users(id SERIAL PRIMARY KEY,username TEXT,hash TEXT,salt TEXT,balance INT DEFAULT 0,total INT DEFAULT 0,created BIGINT);
CREATE UNIQUE INDEX IF NOT EXISTS u_name ON users(lower(username));
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,uid INT,exp BIGINT);
CREATE TABLE IF NOT EXISTS products(id SERIAL PRIMARY KEY,name TEXT,price INT,descr TEXT,active BOOL DEFAULT true);
ALTER TABLE products ADD COLUMN IF NOT EXISTS img TEXT;
CREATE TABLE IF NOT EXISTS items(id SERIAL PRIMARY KEY,pid INT,data TEXT,sold BOOL DEFAULT false,buyer INT);
CREATE TABLE IF NOT EXISTS orders(id SERIAL PRIMARY KEY,uid INT,pname TEXT,price INT,data TEXT,at BIGINT);
CREATE TABLE IF NOT EXISTS deposits(id SERIAL PRIMARY KEY,uid INT,amount INT,status TEXT DEFAULT 'pending',at BIGINT);
CREATE TABLE IF NOT EXISTS files(name TEXT PRIMARY KEY,mime TEXT,data BYTEA);
CREATE TABLE IF NOT EXISTS songs(id SERIAL PRIMARY KEY,title TEXT,url TEXT);
CREATE TABLE IF NOT EXISTS admins(id BIGINT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY,v TEXT);`;

let CFG={},ADM=new Set();
const HOOKLOG=[];const hlog=n=>{HOOKLOG.unshift(new Date().toLocaleString('vi-VN',{timeZone:'Asia/Ho_Chi_Minh'})+' · '+n);HOOKLOG.length=Math.min(HOOKLOG.length,10)};
const loadCfg=async()=>{CFG=Object.fromEntries((await q('SELECT k,v FROM meta')).rows.map(r=>[r.k,r.v]))};
const setCfg=async(k,v)=>{if(v==null||v==='')await q('DELETE FROM meta WHERE k=$1',[k]);else await q('INSERT INTO meta VALUES($1,$2) ON CONFLICT(k) DO UPDATE SET v=$2',[k,v]);await loadCfg()};
const loadAdm=async()=>{ADM=new Set((await q('SELECT id FROM admins')).rows.map(r=>String(r.id)))};
const isOwner=id=>String(id)===String(E.ADMIN_ID),isAdmin=id=>isOwner(id)||ADM.has(String(id));
const notify=(t,x={})=>Promise.all([E.ADMIN_ID,...ADM].filter(Boolean).map(id=>tgs('sendMessage',{chat_id:id,text:t,...x}).catch(()=>{})));
const bank=()=>({id:CFG.bank_id||E.BANK_ID||'',acc:CFG.bank_acc||E.BANK_ACC||'',name:CFG.bank_name||E.BANK_NAME||''});
const mode=()=>CFG.deposit_mode||(CFG.bank_key||E.BANK_KEY?'auto':'manual');

const app=express();app.use(express.json({limit:'200kb'}));app.use(express.urlencoded({extended:true,limit:'200kb'}));app.use(express.static(path.join(__dirname,'public')));
const bad=(m,s=400)=>{throw Object.assign(new Error(m),{s})};
const wrap=f=>(req,res)=>f(req,res).catch(e=>{if(!e.s)console.error(e);res.status(e.s||500).json({error:e.s?e.message:'Lỗi máy chủ'})});
const auth=async req=>{const t=(req.headers.authorization||'').slice(7);const u=t&&await one('SELECT u.id,u.username,u.balance,u.total FROM sessions s JOIN users u ON u.id=s.uid WHERE s.token=$1 AND s.exp>$2',[t,now()]);if(!u)bad('Bạn cần đăng nhập',401);return u};
const session=async uid=>{const t=rnd();await q('INSERT INTO sessions VALUES($1,$2,$3)',[t,uid,now()+2592e6]);return t};

app.get('/api/state',wrap(async(_,res)=>{
  const [p,t,s,m]=await Promise.all([
    q('SELECT p.id,p.name,p.price,p.descr,p.img,(SELECT COUNT(*)::int FROM items i WHERE i.pid=p.id AND NOT i.sold) stock FROM products p WHERE p.active ORDER BY p.id'),
    q(`SELECT left(username,3)||'***' name,total FROM users WHERE total>0 ORDER BY total DESC LIMIT 10`),
    one('SELECT (SELECT COUNT(*)::int FROM orders) sold,(SELECT COUNT(*)::int FROM users) users'),
    q('SELECT title,url FROM songs ORDER BY id')]);
  res.json({products:p.rows,top:t.rows,stats:s,cfg:{mode:mode(),name:CFG.name||'shoptrungluon',support:CFG.support||'',video:CFG.video||'',dl:{url:CFG.dl_url||'',label:CFG.dl_label||''},music:m.rows}});
}));
app.post('/api/register',wrap(async(req,res)=>{
  const n=String(req.body.username||''),pw=String(req.body.password||'');
  if(!/^\w{3,20}$/.test(n)||pw.length<6)bad('Tên dùng 3-20 ký tự (chữ, số, _) và mật khẩu từ 6 ký tự');
  const s=rnd();let r;
  try{r=await one('INSERT INTO users(username,hash,salt,created) VALUES($1,$2,$3,$4) RETURNING id',[n,await hash(pw,s),s,now()])}catch{bad('Tên tài khoản đã có người dùng',409)}
  res.json({token:await session(r.id),user:{username:n}});
}));
app.post('/api/login',wrap(async(req,res)=>{
  const u=await one('SELECT * FROM users WHERE lower(username)=lower($1)',[String(req.body.username||'')]);
  if(!u||await hash(String(req.body.password||''),u.salt)!==u.hash)bad('Sai tài khoản hoặc mật khẩu',401);
  res.json({token:await session(u.id),user:{username:u.username}});
}));
app.get('/api/me',wrap(async(req,res)=>{
  const u=await auth(req);
  const [o,d]=await Promise.all([q('SELECT pname,price,data FROM orders WHERE uid=$1 ORDER BY id DESC LIMIT 20',[u.id]),q('SELECT id,amount,status FROM deposits WHERE uid=$1 ORDER BY id DESC LIMIT 20',[u.id])]);
  res.json({...u,orders:o.rows,deposits:d.rows});
}));
app.post('/api/buy',wrap(async(req,res)=>{
  const u=await auth(req),c=await db.connect();
  try{
    await c.query('BEGIN');
    const p=(await c.query('SELECT * FROM products WHERE id=$1 AND active',[+req.body.pid])).rows[0];
    if(!p)bad('Không tìm thấy sản phẩm',404);
    if(!(await c.query('UPDATE users SET balance=balance-$1 WHERE id=$2 AND balance>=$1',[p.price,u.id])).rowCount)bad('Số dư không đủ, hãy nạp thêm tiền');
    const it=(await c.query('UPDATE items SET sold=true,buyer=$1 WHERE id=(SELECT id FROM items WHERE pid=$2 AND NOT sold LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING data',[u.id,p.id])).rows[0];
    if(!it)bad('Sản phẩm đã hết hàng');
    await c.query('INSERT INTO orders(uid,pname,price,data,at) VALUES($1,$2,$3,$4,$5)',[u.id,p.name,p.price,it.data,now()]);
    await c.query('COMMIT');res.json({data:it.data});
  }catch(e){await c.query('ROLLBACK');throw e}finally{c.release()}
}));
app.post('/api/deposit',wrap(async(req,res)=>{
  const u=await auth(req),a=+req.body.amount;
  if(!Number.isInteger(a)||a<10000||a>50000000)bad('Số tiền từ 10.000đ đến 50.000.000đ');
  const d=await one('INSERT INTO deposits(uid,amount,at) VALUES($1,$2,$3) RETURNING id',[u.id,a,now()]),code='NAP'+d.id,b=bank();
  if(mode()==='manual')notify(`🧾 ${code}\nUser: ${u.username}\nSố tiền: ${a}đ`,{reply_markup:{inline_keyboard:[[B('✅ Duyệt','ok:'+d.id,'success'),B('❌ Từ chối','no:'+d.id,'danger')]]}});
  const qr=CFG.qr?`/api/f/qr?v=${CFG.qr}`:b.id&&b.acc?`https://img.vietqr.io/image/${b.id}-${b.acc}-compact2.png?amount=${a}&addInfo=${code}&accountName=${encodeURIComponent(b.name)}`:null;
  res.json({id:d.id,code,qr,bank:`${b.id} ${b.acc} ${b.name}`.trim(),mode:mode()});
}));
app.get('/api/deposit/:id',wrap(async(req,res)=>{const u=await auth(req),d=await one('SELECT status,amount FROM deposits WHERE id=$1 AND uid=$2',[+req.params.id,u.id]);if(!d)bad('Không tìm thấy lệnh nạp',404);res.json(d)}));
app.get('/api/f/:name',wrap(async(req,res)=>{
  const f=await one('SELECT mime,data FROM files WHERE name=$1',[req.params.name]);if(!f)return res.status(404).end();
  const b=f.data,n=b.length,m=/bytes=(\d*)-(\d*)/.exec(req.headers.range||'');
  res.set({'Content-Type':f.mime,'Accept-Ranges':'bytes','Cache-Control':'public,max-age=86400'});
  if(m){const s=m[1]?+m[1]:0,e=m[2]?Math.min(+m[2],n-1):n-1;res.status(206).set('Content-Range',`bytes ${s}-${e}/${n}`).send(b.subarray(s,e+1))}else res.send(b);
}));
app.get('/api/bank-hook',(_,res)=>res.send('bank-hook OK · API key '+(CFG.bank_key||E.BANK_KEY?'đã cài':'chưa cài')));
app.post('/api/bank-hook',wrap(async(req,res)=>{
  const key=CFG.bank_key||E.BANK_KEY,given=(req.headers.authorization||'').replace(/^(Apikey|Bearer)\s+/i,'').trim()||String(req.headers['secure-token']||'');
  if(!key){hlog('❌ 401 · server chưa cài API key (gõ /apikey trong bot)');bad('Unauthorized',401)}
  if(given!==key){hlog(`❌ 401 · sai key (SePay gửi key dài ${given.length} ký tự, key trong bot dài ${key.length})`);bad('Unauthorized',401)}
  const b=req.body||{},tx=Array.isArray(b.data)?b.data:b.data?[b.data]:[b];let done=0;
  if(mode()!=='auto'){for(const t of tx){const amt=+(t.transferAmount??t.amount??0);if(amt>0&&(!t.transferType||t.transferType==='in')){const txt=[t.content,t.description].filter(Boolean).join(' ');hlog(`ℹ️ duyệt chay: nhận ${amt}đ "${txt.slice(0,40)}"`);notify(`🏦 Nhận ${amt}đ · nội dung: ${txt.slice(0,80)}\nĐang ở chế độ duyệt chay, vào /cho để duyệt.`)}}return res.json({success:true,done:0})}
  for(const t of tx){
    const amt=+(t.transferAmount??t.amount??0),txt=[t.code,t.content,t.description].filter(Boolean).join(' '),mm=/NAP[\s_-]*(\d+)/i.exec(txt);
    if(t.transferType&&t.transferType!=='in'){hlog('ℹ️ bỏ qua giao dịch tiền ra');continue}
    if(amt<=0){hlog('⚠️ số tiền = 0');continue}
    let d=mm&&await one('SELECT id,amount,status FROM deposits WHERE id=$1',[+mm[1]]),how='';
    if(!d&&CFG.match_amount!=='off'){const c=await q(`SELECT id,amount,status FROM deposits WHERE status='pending' AND amount=$1 AND at>$2`,[amt,now()-30*60*1000]);if(c.rows.length===1){d=c.rows[0];how=' (ghép theo số tiền)'}}
    if(!d){hlog(`⚠️ nhận ${amt}đ nhưng không khớp lệnh nạp nào: "${txt.slice(0,60)}"`);notify(`⚠️ Nhận ${amt}đ nhưng không khớp lệnh nạp nào (nội dung: "${txt.slice(0,80)}"). Nếu đúng khách thì cộng tay bằng /cong user|số tiền.`);continue}
    if(d.status!=='pending'){hlog(`ℹ️ NAP${d.id} đã xử lý trước đó`);continue}
    await settle(d.id,true,amt);const u=await one('SELECT u.username FROM deposits d JOIN users u ON u.id=d.uid WHERE d.id=$1',[d.id]);
    done++;hlog(`✅ NAP${d.id} +${amt}đ${how}`);notify(`🏦 Tự động nạp NAP${d.id}${how}: +${amt}đ cho ${u?u.username:'?'}`);
  }
  res.json({success:true,done});
}));

async function settle(id,ok,amt){
  const d=await one(`UPDATE deposits SET status=$2,amount=COALESCE($3::int,amount) WHERE id=$1 AND status='pending' RETURNING uid,amount`,[id,ok?'ok':'no',amt||null]);
  if(!d)return 'Đã xử lý trước đó';
  if(ok)await q('UPDATE users SET balance=balance+$2,total=total+$2 WHERE id=$1',[d.uid,d.amount]);
  return ok?`✅ Đã cộng ${d.amount}đ`:'❌ Đã từ chối';
}

/* ===== BOT TELEGRAM ===== */
const B=(text,cb,style)=>({text,callback_data:cb,...(style?{style}:{})});
const h=s=>String(s).replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
const nf=n=>Number(n).toLocaleString('vi-VN');
const show=(chat,mid,text,kb)=>{const b={chat_id:chat,text:String(text).slice(0,4000),parse_mode:'HTML',reply_markup:{inline_keyboard:kb||[]}};return mid?tgs('editMessageText',{...b,message_id:mid}):tgs('sendMessage',b)};
async function homeData(){
  const r=await one(`SELECT (SELECT COUNT(*)::int FROM users) u,(SELECT COUNT(*)::int FROM orders) n,(SELECT COALESCE(SUM(price),0)::int FROM orders) o,(SELECT COALESCE(SUM(amount),0)::int FROM deposits WHERE status='ok') d,(SELECT COUNT(*)::int FROM deposits WHERE status='pending') c,(SELECT COUNT(*)::int FROM products) p`);
  const text=`<b>🛍 BOT QUẢN LÝ SHOP 24/7</b>\n<blockquote>╭─────────────────╮\n│ 🏷 <b>Shop:</b> ${h(CFG.name||'shoptrungluon')}\n│ 👑 <b>Admin:</b> <code>${1+ADM.size}</code> người\n├─────────────────\n│ 👥 <b>Thành viên:</b> <code>${nf(r.u)}</code>\n│ 📦 <b>Sản phẩm:</b> <code>${r.p}</code>\n│ 🛒 <b>Đơn đã bán:</b> <code>${nf(r.n)}</code>\n│ 💵 <b>Doanh thu:</b> <code>${nf(r.o)}đ</code>\n│ 💰 <b>Tổng nạp:</b> <code>${nf(r.d)}đ</code>\n╰─────────────────╯</blockquote>`;
  const kb=[[B('📦 Sản phẩm','m:sp','success'),(mode()==='auto'?B('💰 Lịch sử nạp','m:cho','success'):B(`💰 Nạp chờ (${r.c})`,'m:cho',r.c?'danger':'success'))],[B('📊 Thống kê','m:tk','success'),B('🎵 Nhạc','m:nhac','success')],[B('⚙️ Cấu hình','m:cfg','success'),B('👥 Admin','m:adm','success')],[B('🏦 Chế độ nạp: '+(mode()==='auto'?'Tự động':'Duyệt chay'),'m:mode','primary')],[B('❓ Danh sách lệnh','m:help','primary'),B('🔄 Làm mới','m:home','primary')]];
  if(E.RAILWAY_PUBLIC_DOMAIN)kb.push([{text:'🌐 Mở website',url:'https://'+E.RAILWAY_PUBLIC_DOMAIN,style:'primary'}]);
  return {text,kb};
}
const HELP=`<b>QUẢN LÝ SHOP</b>

<b>Sản phẩm</b>
/addsp tên|giá|mô tả — thêm
/sua id|tên|giá|mô tả — sửa (ô trống giữ nguyên)
/gia id giá — đổi giá nhanh
/xoasp id — xoá hẳn · /an id — ẩn · /hiensp id — hiện lại
/nhap id — nhập hàng, mỗi dòng sau là 1 món (số lượng = số dòng)
/anh id link — ảnh bằng link · /anh id xoa — bỏ ảnh
📷 Gửi ảnh kèm chú thích <code>/anh id</code> — ảnh từ Telegram
/ds — sản phẩm và tồn kho

<b>Cửa hàng</b>
/tenshop tên — đổi tên shop
/hotro link — link người hỗ trợ (nút liên hệ)
/linktai link|nhãn — link tải · /linktai xoa
/video link — video hướng dẫn (YouTube/mp4) · /video xoa
🎬 Gửi video kèm chú thích <code>/video</code>
/themnhac link|tên — thêm nhạc · 🎵 hoặc gửi file nhạc kèm chú thích <code>/themnhac tên</code>
/dsnhac · /xoanhac id|all (đổi nhạc = xoá bài cũ rồi thêm bài mới)

<b>Tiền</b>
/chedo auto|tay — chế độ nạp: ngân hàng tự động hoặc duyệt chay
/ghep bat|tat — tự ghép nạp theo số tiền khi nội dung thiếu mã NAP
/bank mãNH|stk|tên chủ TK — thông tin ngân hàng
/qr — gửi ảnh QR kèm chú thích <code>/qr</code> · /qr xoa
/apikey key — API ngân hàng (SePay/Casso) để tự động duyệt nạp
/cho — lệnh nạp chờ · /cong user|số tiền · /tk — thống kê
/hook — xem SePay đã gọi về server chưa (kiểm tra tự động nạp)
/thu số_lệnh — giả lập SePay để thử tự cộng tiền cho 1 lệnh nạp đang chờ

<b>Admin</b>
/themadmin id · /xoaadmin id · /dsadmin (chỉ chủ shop)
/cauhinh — xem cấu hình hiện tại`;
const say=(chat,t,x={})=>tgs('sendMessage',{chat_id:chat,text:String(t).slice(0,4000),...x});
const att=m=>m.photo?{id:m.photo[m.photo.length-1].file_id,mime:'image/jpeg',size:0}:(x=>x&&{id:x.file_id,mime:x.mime_type||'application/octet-stream',size:x.file_size||0})(m.audio||m.video||m.voice||m.document);
async function saveFile(name,a){
  if(a.size>2e7)throw new Error('File quá 20MB (giới hạn của Telegram). Hãy gửi link thay thế.');
  const f=(await tg('getFile',{file_id:a.id})).result,r=await fetch(`https://api.telegram.org/file/bot${E.BOT_TOKEN}/${f.file_path}`),buf=Buffer.from(await r.arrayBuffer());
  const p=f.file_path,mime=a.mime!=='application/octet-stream'?a.mime:/\.png$/i.test(p)?'image/png':/\.mp3$/i.test(p)?'audio/mpeg':/\.mp4$/i.test(p)?'video/mp4':/\.jpe?g$/i.test(p)?'image/jpeg':a.mime;
  await q('INSERT INTO files(name,mime,data) VALUES($1,$2,$3) ON CONFLICT(name) DO UPDATE SET mime=$2,data=$3',[name,mime,buf]);return now();
}
async function listSp(){const r=await q(`SELECT p.id,p.name,p.price,p.active,p.img IS NOT NULL hi,(SELECT COUNT(*)::int FROM items i WHERE i.pid=p.id AND NOT i.sold) s FROM products p ORDER BY p.id`);return r.rows.map(p=>`#${p.id} ${p.name} · ${p.price}đ · SL ${p.s}${p.hi?' · có ảnh':''}${p.active?'':' · (ẩn)'}`).join('\n')||'Chưa có sản phẩm. Dùng /addsp tên|giá|mô tả'}
async function listCho(chat){if(mode()==='auto')return panel(chat,null,'cho');const r=await q(`SELECT d.id,d.amount,u.username FROM deposits d JOIN users u ON u.id=d.uid WHERE d.status='pending' ORDER BY d.id LIMIT 10`);if(!r.rows.length)return say(chat,'Không có lệnh nạp nào đang chờ');for(const d of r.rows)await say(chat,`🧾 NAP${d.id}\nUser: ${d.username}\nSố tiền: ${d.amount}đ`,{reply_markup:{inline_keyboard:[[B('✅ Duyệt','ok:'+d.id,'success'),B('❌ Từ chối','no:'+d.id,'danger')]]}})}
async function stats(){const r=await one(`SELECT (SELECT COUNT(*)::int FROM users) u,(SELECT COUNT(*)::int FROM orders) n,(SELECT COALESCE(SUM(price),0)::int FROM orders) o,(SELECT COALESCE(SUM(amount),0)::int FROM deposits WHERE status='ok') d,(SELECT COUNT(*)::int FROM deposits WHERE status='pending') c`);return `👥 ${r.u} thành viên\n🛒 ${r.n} đơn · doanh thu ${r.o}đ\n💰 Tổng nạp ${r.d}đ\n⏳ ${r.c} lệnh nạp đang chờ`}
async function cfgText(){const b=bank(),n=(await one('SELECT COUNT(*)::int c FROM songs')).c;return `💳 Chế độ nạp: ${mode()==='auto'?'ngân hàng tự động':'duyệt chay'}\n🏷 Tên shop: ${CFG.name||'shoptrungluon'}\n💬 Hỗ trợ: ${CFG.support||'chưa có'}\n⬇️ Link tải: ${CFG.dl_url||'chưa có'}\n🎬 Video hướng dẫn: ${CFG.video||'chưa có'}\n🏦 Ngân hàng: ${b.id||'?'} ${b.acc||'?'} ${b.name}\n🔑 API ngân hàng: ${CFG.bank_key||E.BANK_KEY?'đã cài':'chưa cài'}\n🧾 QR riêng: ${CFG.qr?'có':'không (dùng VietQR tự tạo)'}\n🎵 Nhạc: ${n} bài\n👥 Admin phụ: ${ADM.size}`}
async function panel(chat,mid,k){
  const [t,id]=k.split(':'),home=[B('⬅️ Về menu','m:home','primary')];
  if(t==='sp'){
    const r=await q(`SELECT p.id,p.name,p.price,p.active,(SELECT COUNT(*)::int FROM items i WHERE i.pid=p.id AND NOT i.sold) s FROM products p ORDER BY p.id LIMIT 60`);
    const kb=r.rows.map(p=>[B(`#${p.id} ${p.name} · ${nf(p.price)}đ · SL ${p.s}${p.active?'':' · ẩn'}`,'p:'+p.id,p.s<1||!p.active?'danger':'success')]);
    return show(chat,mid,`<b>📦 SẢN PHẨM</b>\n<blockquote>Bấm vào sản phẩm để xem và quản lý.\n➕ Thêm mới: <code>/addsp tên|giá|mô tả</code></blockquote>`,[...kb,home]);
  }
  if(t==='p'||t==='pd'){
    const p=await one(`SELECT p.*,(SELECT COUNT(*)::int FROM items i WHERE i.pid=p.id AND NOT i.sold) s FROM products p WHERE p.id=$1`,[+id]);
    if(!p)return panel(chat,mid,'sp');
    if(t==='pd')return show(chat,mid,`<b>🗑 Xoá SP #${p.id}: ${h(p.name)}?</b>\n<blockquote>Hàng chưa bán của sản phẩm này sẽ bị xoá. Không hoàn tác được.</blockquote>`,[[B('✅ Xoá thật','py:'+p.id,'danger'),B('↩️ Huỷ','p:'+p.id,'primary')]]);
    return show(chat,mid,`<b>📦 SP #${p.id}: ${h(p.name)}</b>\n<blockquote>╭─────────────────╮\n│ 💵 <b>Giá:</b> <code>${nf(p.price)}đ</code>\n│ 📦 <b>Số lượng:</b> <code>${p.s}</code>\n│ 🖼 <b>Ảnh:</b> ${p.img?'có':'chưa có'}\n│ 👁 <b>Trạng thái:</b> ${p.active?'đang bán':'đang ẩn'}\n│ 📝 ${h(p.descr||'chưa có mô tả')}\n╰─────────────────╯</blockquote>\n<b>Lệnh nhanh</b>\n<code>/gia ${p.id} 100000</code>\n<code>/nhap ${p.id}</code> rồi mỗi dòng 1 món\n<code>/sua ${p.id}|tên mới||mô tả</code>\nẢnh: gửi ảnh kèm chú thích <code>/anh ${p.id}</code>`,[[B(p.active?'🙈 Ẩn':'👁 Hiện','pt:'+p.id,'primary'),B('🗑 Xoá','pd:'+p.id,'danger')],[B('⬅️ Danh sách','m:sp','primary')]]);
  }
  if(t==='cho'&&mode()==='auto'){const r=await q(`SELECT d.id,d.amount,d.status,u.username FROM deposits d JOIN users u ON u.id=d.uid ORDER BY d.id DESC LIMIT 15`),L={pending:'⏳ chờ thanh toán',ok:'✅ đã nạp',no:'❌ từ chối'};
    return show(chat,mid,`<b>💰 LỊCH SỬ NẠP</b>\n<blockquote>🏦 Đang ở chế độ tự động: tiền vào là tự cộng, không cần duyệt.\n${r.rows.length?r.rows.map(d=>`NAP${d.id} · ${h(d.username)} · ${nf(d.amount)}đ · ${L[d.status]}`).join('\n'):'Chưa có lệnh nạp nào.'}</blockquote>\nMuốn duyệt tay: <code>/chedo tay</code>`,[home])}
  if(t==='cho'){
    const r=await q(`SELECT d.id,d.amount,u.username FROM deposits d JOIN users u ON u.id=d.uid WHERE d.status='pending' ORDER BY d.id LIMIT 20`);
    return show(chat,mid,`<b>💰 LỆNH NẠP CHỜ</b>\n<blockquote>${r.rows.length?'Bấm ✅ để duyệt, ❌ để từ chối.':'Không có lệnh nạp nào đang chờ.'}</blockquote>`,[...r.rows.map(d=>[B(`✅ NAP${d.id} · ${d.username} · ${nf(d.amount)}đ`,'ko:'+d.id,'success'),B('❌','kn:'+d.id,'danger')]),home]);
  }
  if(t==='tk')return show(chat,mid,`<b>📊 THỐNG KÊ</b>\n<blockquote>${h(await stats())}</blockquote>`,[home]);
  if(t==='nhac'){const r=await q('SELECT id,title FROM songs ORDER BY id LIMIT 40');return show(chat,mid,`<b>🎵 NHẠC NỀN</b>\n<blockquote>${r.rows.length?'Bấm 🗑 để xoá bài. Web phát lần lượt các bài trong danh sách.':'Chưa có bài nào, web dùng music.mp3 mặc định.'}\n➕ Thêm: <code>/themnhac link|tên</code> hoặc gửi file nhạc kèm chú thích <code>/themnhac tên</code></blockquote>`,[...r.rows.map(s=>[B(`🗑 #${s.id} ${s.title}`.slice(0,60),'sd:'+s.id,'danger')]),home])}
  if(t==='cfg')return show(chat,mid,`<b>⚙️ CẤU HÌNH</b>\n<blockquote>${h(await cfgText())}</blockquote>\n<code>/tenshop</code> <code>/hotro</code> <code>/linktai</code> <code>/video</code> <code>/bank</code> <code>/qr</code> <code>/apikey</code>`,[home]);
  if(t==='adm')return show(chat,mid,`<b>👥 ADMIN</b>\n<blockquote>👑 Chủ shop: <code>${h(E.ADMIN_ID)}</code>\n${[...ADM].map(i=>'• <code>'+i+'</code>').join('\n')||'Chưa có admin phụ'}</blockquote>\n<code>/themadmin id</code> · <code>/xoaadmin id</code>`,[home]);
  if(t==='mode'){const m=mode(),warn=m==='auto'&&!((CFG.bank_key||E.BANK_KEY)&&bank().acc)?'\n⚠️ Chưa cài đủ /bank và /apikey nên chế độ tự động chưa hoạt động.':'';
    return show(chat,mid,`<b>🏦 CHẾ ĐỘ NẠP TIỀN</b>\n<blockquote>Đang dùng: <b>${m==='auto'?'Ngân hàng + cộng tiền tự động':'Duyệt chay (admin duyệt tay)'}</b>${warn}\n\n🏦 Tự động: khách chuyển khoản, SePay báo về, tiền tự vào số dư.\n✋ Duyệt chay: khách gửi yêu cầu, bot nhắn bạn kèm nút Duyệt hoặc Từ chối.</blockquote>`,[[B((m==='auto'?'✅ ':'')+'🏦 Tự động','dm:auto','success'),B((m==='manual'?'✅ ':'')+'✋ Duyệt chay','dm:manual','success')],home])}
  if(t==='help')return show(chat,mid,HELP,[home]);
  const r=await homeData();return show(chat,mid,r.text,r.kb);
}

async function audioOk(u){
  if(/(youtube\.com|youtu\.be|spotify\.com|zingmp3\.vn|tiktok\.com|soundcloud\.com|nhaccuatui\.com|drive\.google\.com|facebook\.com)/i.test(u))return 'Link này là trang web (YouTube, Spotify, Zing, TikTok, Drive...) nên không phát được. Hãy gửi file mp3 trực tiếp vào bot kèm chú thích /themnhac tên bài.';
  try{const r=await fetch(u,{headers:{Range:'bytes=0-1'},redirect:'follow',signal:AbortSignal.timeout(8000)}),t=(r.headers.get('content-type')||'').toLowerCase();
    if(!r.ok&&r.status!==206)return 'Không mở được link này (mã '+r.status+'). Hãy gửi file mp3 trực tiếp vào bot.';
    if(/^text\//.test(t))return 'Link này là trang web, không phải file nhạc trực tiếp. Hãy gửi file mp3 vào bot kèm chú thích /themnhac tên bài.';
    return true}catch{return 'Không mở được link này. Hãy gửi file mp3 trực tiếp vào bot kèm chú thích /themnhac tên bài.'}
}
async function cmd(m){
  const chat=m.chat.id,say2=(t,x)=>say(chat,t,x),raw=(m.text||m.caption||'').trim(),w=raw.split(/\s/)[0],c=w.replace(/@.*/,'').toLowerCase(),a=raw.slice(w.length).trim(),n=a.split('|').map(s=>s.trim()),at=att(m),owner=isOwner(m.from.id),url=s=>/^https?:\/\//.test(s||'');let out='';
  switch(c){
    case '/start':case '/menu':return panel(chat,null,'home');
    case '/help':return say2(HELP,{parse_mode:'HTML'});
    case '/addsp':{if(!n[0])return say2('Dùng: /addsp tên|giá|mô tả');const r=await one('INSERT INTO products(name,price,descr) VALUES($1,$2,$3) RETURNING id',[n[0],+n[1]||0,n[2]||'']);out=`✅ Đã thêm SP #${r.id}\nNhập hàng: /nhap ${r.id} (mỗi dòng sau là 1 món)\nĐặt ảnh: gửi ảnh kèm chú thích /anh ${r.id}`;break}
    case '/sua':{const r=await q(`UPDATE products SET name=COALESCE(NULLIF($2,''),name),price=COALESCE($3::int,price),descr=COALESCE(NULLIF($4,''),descr) WHERE id=$1`,[+n[0],n[1]||'',n[2]?+n[2]:null,n[3]||'']);out=r.rowCount?'✅ Đã sửa':'❌ Không có SP này';break}
    case '/gia':{const [id,g]=a.split(/\s+/),r=await q('UPDATE products SET price=$2 WHERE id=$1',[+id,+g||0]);out=r.rowCount?`✅ SP #${id} giờ giá ${+g||0}đ`:'❌ Không có SP này';break}
    case '/xoasp':{const id=+a;await q('DELETE FROM items WHERE pid=$1 AND NOT sold',[id]);await q('DELETE FROM files WHERE name=$1',['p'+id]);const r=await q('DELETE FROM products WHERE id=$1',[id]);out=r.rowCount?`✅ Đã xoá SP #${id}`:'❌ Không có SP này';break}
    case '/an':case '/hiensp':{const r=await q('UPDATE products SET active=$2 WHERE id=$1',[+a,c==='/hiensp']);out=r.rowCount?(c==='/an'?'✅ Đã ẩn sản phẩm':'✅ Đã hiện sản phẩm'):'❌ Không có SP này';break}
    case '/nhap':{const L=a.split('\n'),id=+L[0],rows=L.slice(1).map(s=>s.trim()).filter(Boolean);if(!id)return say2('Dùng: /nhap id rồi mỗi dòng 1 món');if(rows.length)await q('INSERT INTO items(pid,data) SELECT $1,unnest($2::text[])',[id,rows]);out=`✅ Đã nhập ${rows.length} món vào SP #${id}`;break}
    case '/anh':{const [id,u]=a.split(/\s+/);
      if(!(await one('SELECT 1 FROM products WHERE id=$1',[+id])))return say2('❌ Không có SP này. Dùng: /anh id link, hoặc gửi ảnh kèm chú thích /anh id');
      if(u==='xoa'){await q('UPDATE products SET img=NULL WHERE id=$1',[+id]);await q('DELETE FROM files WHERE name=$1',['p'+id]);out='✅ Đã bỏ ảnh';break}
      if(at){const v=await saveFile('p'+id,at);await q('UPDATE products SET img=$2 WHERE id=$1',[+id,`/api/f/p${id}?v=${v}`]);out=`✅ Đã đặt ảnh cho SP #${id}`;break}
      if(!url(u))return say2('Dùng: /anh id link, hoặc gửi ảnh kèm chú thích /anh id');
      await q('UPDATE products SET img=$2 WHERE id=$1',[+id,u]);out='✅ Đã đặt ảnh';break}
    case '/ds':out=await listSp();break;
    case '/tenshop':if(!a)return say2('Dùng: /tenshop tên mới');await setCfg('name',a.slice(0,30));out='✅ Đã đổi tên shop thành '+a.slice(0,30);break;
    case '/hotro':if(a!=='xoa'&&!url(a))return say2('Dùng: /hotro link (ví dụ https://t.me/ten_ban) hoặc /hotro xoa');await setCfg('support',a==='xoa'?'':a);out='✅ Đã cập nhật link hỗ trợ';break;
    case '/linktai':if(a==='xoa'){await setCfg('dl_url','');await setCfg('dl_label','');out='✅ Đã xoá link tải';break}if(!url(n[0]))return say2('Dùng: /linktai link|nhãn nút');await setCfg('dl_url',n[0]);await setCfg('dl_label',n[1]||'');out='✅ Đã cập nhật link tải';break;
    case '/video':{if(a==='xoa'){await q('DELETE FROM files WHERE name=$1',['video']);await setCfg('video','');out='✅ Đã xoá video';break}
      if(at){const v=await saveFile('video',at);await setCfg('video',`/api/f/video?v=${v}`);out='✅ Đã đặt video hướng dẫn';break}
      if(!url(a))return say2('Dùng: /video link (YouTube hoặc mp4), hoặc gửi video kèm chú thích /video');await setCfg('video',a);out='✅ Đã đặt video hướng dẫn';break}
    case '/themnhac':{let r;
      if(at){const title=a||(m.audio&&(m.audio.title||m.audio.file_name))||'Bài hát';r=await one('INSERT INTO songs(title,url) VALUES($1,$2) RETURNING id',[title,'']);
        try{const v=await saveFile('m'+r.id,at);await q('UPDATE songs SET url=$2 WHERE id=$1',[r.id,`/api/f/m${r.id}?v=${v}`])}catch(e){await q('DELETE FROM songs WHERE id=$1',[r.id]);throw e}out=`✅ Đã thêm bài #${r.id}: ${title}`;break}
      if(!url(n[0]))return say2('Dùng: /themnhac link|tên bài, hoặc gửi file nhạc kèm chú thích /themnhac tên bài');
      {const ok=await audioOk(n[0]);if(ok!==true)return say2('❌ '+ok)}
      r=await one('INSERT INTO songs(title,url) VALUES($1,$2) RETURNING id',[n[1]||'Bài hát',n[0]]);out=`✅ Đã thêm bài #${r.id}`;break}
    case '/dsnhac':{const r=await q('SELECT id,title FROM songs ORDER BY id');out=r.rows.map(s=>`#${s.id} ${s.title}`).join('\n')||'Chưa có bài nào (web dùng music.mp3 mặc định)';break}
    case '/xoanhac':{if(a==='all'){await q('DELETE FROM songs');await q(`DELETE FROM files WHERE name ~ '^m[0-9]+$'`);out='✅ Đã xoá toàn bộ nhạc';break}await q('DELETE FROM songs WHERE id=$1',[+a]);await q('DELETE FROM files WHERE name=$1',['m'+(+a)]);out='✅ Đã xoá bài nhạc';break}
    case '/bank':if(!n[1])return say2('Dùng: /bank mãNH|số tài khoản|tên chủ TK (ví dụ /bank VCB|0123456789|NGUYEN VAN A)');await setCfg('bank_id',n[0].toUpperCase());await setCfg('bank_acc',n[1]);await setCfg('bank_name',n[2]||'');out='✅ Đã cập nhật ngân hàng';break;
    case '/apikey':{if(a==='xoa'){await setCfg('bank_key','');out='✅ Đã xoá API key';break}if(a.length<8)return say2('Dùng: /apikey chuỗi_key (ít nhất 8 ký tự)');await setCfg('bank_key',a);out=`✅ Đã lưu API key.\nWebhook: https://${E.RAILWAY_PUBLIC_DOMAIN||'domain-cua-ban'}/api/bank-hook\nTrên SePay/Casso: dán URL này, chọn xác thực API Key với đúng key vừa đặt. Nội dung chuyển khoản phải có mã NAPxxx.`;break}
    case '/qr':{if(a==='xoa'){await q('DELETE FROM files WHERE name=$1',['qr']);await setCfg('qr','');out='✅ Đã xoá QR riêng, web dùng VietQR tự tạo';break}if(!at)return say2('Gửi ảnh QR kèm chú thích /qr');const v=await saveFile('qr',at);await setCfg('qr',String(v));out='✅ Đã đặt mã QR riêng';break}
    case '/themadmin':{if(!owner)return say2('Chỉ chủ shop (ADMIN_ID) mới thêm được admin');const id=a.replace(/\D/g,'');if(!id)return say2('Dùng: /themadmin id_telegram (lấy ID từ @userinfobot)');await q('INSERT INTO admins VALUES($1) ON CONFLICT DO NOTHING',[id]);await loadAdm();out=`✅ Đã thêm admin ${id}. Người này cần mở bot và bấm Start.`;break}
    case '/xoaadmin':{if(!owner)return say2('Chỉ chủ shop mới xoá được admin');await q('DELETE FROM admins WHERE id=$1',[a.replace(/\D/g,'')||0]);await loadAdm();out='✅ Đã xoá admin';break}
    case '/dsadmin':out=`👑 Chủ shop: ${E.ADMIN_ID}\n`+([...ADM].map(i=>'• '+i).join('\n')||'Chưa có admin phụ');break;
    case '/thu':{const d=await one(`SELECT id,amount FROM deposits WHERE id=$1 AND status='pending'`,[+a.replace(/\D/g,'')||0]),key=CFG.bank_key||E.BANK_KEY;
      if(!d)return say2('Dùng: /thu số_lệnh (ví dụ /thu 7). Lệnh nạp phải đang chờ. Lệnh này giả lập SePay gọi về server để thử tự động cộng.');
      if(!key)return say2('Chưa cài /apikey nên chưa thử được.');
      const r=await fetch(`http://127.0.0.1:${E.PORT||3000}/api/bank-hook`,{method:'POST',headers:{'content-type':'application/json',authorization:'Apikey '+key},body:JSON.stringify({transferType:'in',transferAmount:d.amount,content:'NAP'+d.id+' thu'})});
      out=`Giả lập SePay gọi về server: mã ${r.status}\nChế độ nạp hiện tại: ${mode()==='auto'?'tự động':'duyệt chay'}\n`+HOOKLOG.slice(0,2).join('\n');break}
    case '/hook':out=HOOKLOG.join('\n')||'Chưa có cuộc gọi nào từ SePay tới server (tính từ lần khởi động gần nhất).';break;
    case '/ghep':{const v=a.toLowerCase();if(/^(tat|off|tắt)$/.test(v)){await setCfg('match_amount','off');out='✅ Đã tắt tự ghép theo số tiền'}else if(/^(bat|on|bật)$/.test(v)){await setCfg('match_amount','');out='✅ Đã bật tự ghép theo số tiền (khi nội dung thiếu mã NAP)'}else out='Dùng: /ghep bat hoặc /ghep tat. Hiện đang: '+(CFG.match_amount==='off'?'tắt':'bật');break}
    case '/chedo':{const v=a.toLowerCase().trim();
      if(/^(auto|tudong|tự động)$/.test(v)){await setCfg('deposit_mode','auto');out='✅ Đã chuyển sang nạp ngân hàng tự động'+(!((CFG.bank_key||E.BANK_KEY)&&bank().acc)?'\n⚠️ Chưa cài đủ /bank và /apikey nên chưa tự cộng được.':'');break}
      if(/^(tay|manual|chay|duyetchay|duyệt chay)$/.test(v)){await setCfg('deposit_mode','manual');out='✅ Đã chuyển sang duyệt chay (admin duyệt tay)';break}
      return panel(chat,null,'mode')}
    case '/cauhinh':out=await cfgText();break;
    case '/cho':return listCho(chat);
    case '/cong':{const r=await one('UPDATE users SET balance=balance+$2,total=total+$2 WHERE lower(username)=lower($1) RETURNING balance',[n[0],+n[1]||0]);out=r?`✅ Số dư mới: ${r.balance}đ`:'❌ Không có user này';break}
    case '/tk':out=await stats();break;
    default:return at?say2('Gửi kèm chú thích: /anh id, /qr, /themnhac tên hoặc /video'):panel(chat,null,'home');
  }
  await say2(out);
}
async function handle(u){
  const cq=u.callback_query;
  if(cq){
    if(!isAdmin(cq.from.id))return;
    const [a,x]=cq.data.split(':'),chat=cq.message.chat.id,mid=cq.message.message_id;let note='';
    if((a==='ok'||a==='no'||a==='ko'||a==='kn')&&mode()==='auto'){await tg('answerCallbackQuery',{callback_query_id:cq.id,text:'Đang ở chế độ tự động, không cần duyệt. Muốn duyệt tay hãy gõ /chedo tay'});return}
    if(a==='ok'||a==='no'){const r=await settle(+x,a==='ok');await tg('answerCallbackQuery',{callback_query_id:cq.id,text:r});return tg('editMessageText',{chat_id:chat,message_id:mid,text:`NAP${x}: ${r}`})}
    if(a==='dm'){await setCfg('deposit_mode',x==='auto'?'auto':'manual');note=x==='auto'?'Đã chuyển sang nạp tự động':'Đã chuyển sang duyệt chay'}
    if(a==='ko'||a==='kn')note=await settle(+x,a==='ko');
    if(a==='pt')await q('UPDATE products SET active=NOT active WHERE id=$1',[+x]);
    if(a==='py'){await q('DELETE FROM items WHERE pid=$1 AND NOT sold',[+x]);await q('DELETE FROM files WHERE name=$1',['p'+(+x)]);await q('DELETE FROM products WHERE id=$1',[+x]);note='Đã xoá sản phẩm'}
    if(a==='sd'){await q('DELETE FROM songs WHERE id=$1',[+x]);await q('DELETE FROM files WHERE name=$1',['m'+(+x)]);note='Đã xoá bài nhạc'}
    await tg('answerCallbackQuery',{callback_query_id:cq.id,...(note?{text:note}:{})});
    const to={dm:'mode',m:x,ko:'cho',kn:'cho',pt:'p:'+x,p:'p:'+x,pd:'pd:'+x,py:'sp',sd:'nhac'}[a];
    if(to)return panel(chat,mid,to);
    return;
  }
  const m=u.message;if(!m||!isAdmin(m.from.id))return;
  try{await cmd(m)}catch(e){console.error(e);await say(m.chat.id,'❌ '+(e.message||e))}
}
async function poll(){
  if(!E.BOT_TOKEN||!E.ADMIN_ID)return console.log('Chưa cấu hình BOT_TOKEN/ADMIN_ID, bỏ qua bot');
  await tg('deleteWebhook',{}).catch(()=>{});
  await tg('setMyCommands',{commands:[{command:'menu',description:'Bảng điều khiển'},{command:'help',description:'Danh sách lệnh'},{command:'ds',description:'Sản phẩm và tồn kho'},{command:'cho',description:'Lệnh nạp đang chờ'},{command:'tk',description:'Thống kê'},{command:'cauhinh',description:'Cấu hình hiện tại'}]}).catch(()=>{});
  let off=0;
  for(;;){try{
    const r=await tg('getUpdates',{offset:off,timeout:50,allowed_updates:['message','callback_query']});
    if(!r.ok){console.error('Telegram:',r.description);await sleep(5000);continue}
    for(const u of r.result){off=u.update_id+1;await handle(u).catch(console.error)}
  }catch(e){console.error(e.message);await sleep(5000)}}
}
(async()=>{
  await q(SCHEMA);
  if((await q(`INSERT INTO meta VALUES('seeded','1') ON CONFLICT DO NOTHING`)).rowCount&&!(await one('SELECT 1 FROM products LIMIT 1')))await q(`INSERT INTO products(name,price,descr) VALUES('SP 1',50000,''),('SP 2',100000,''),('SP 3',200000,''),('SP 4',500000,'')`);
  await loadCfg();await loadAdm();
  app.listen(E.PORT||3000,()=>console.log('Server chạy'));poll();
})().catch(e=>{console.error(e);process.exit(1)});
