const express = require("express");
const session = require("express-session");
const SQLiteStore = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const helmet = require("helmet");
const { rateLimit } = require("express-rate-limit");
const crypto = require("crypto");
const path = require("path");

const app = express();
const db = new SQLiteStore(process.env.DB_PATH || path.join(__dirname, "babki.sqlite"));
const PORT = process.env.PORT || 3000;
const DAY = 24 * 60 * 60 * 1000;

db.pragma("journal_mode = WAL");
db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE,
 email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, coins INTEGER NOT NULL DEFAULT 100000,
 role TEXT NOT NULL DEFAULT 'user', banned INTEGER NOT NULL DEFAULT 0,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS gifts (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, emoji TEXT NOT NULL,
 base_price INTEGER NOT NULL, rarity TEXT NOT NULL DEFAULT 'Обычный', active INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS inventory (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, gift_id INTEGER NOT NULL,
 acquired_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS friendships (
 id INTEGER PRIMARY KEY AUTOINCREMENT, from_user INTEGER NOT NULL, to_user INTEGER NOT NULL,
 status TEXT NOT NULL DEFAULT 'pending', UNIQUE(from_user,to_user)
);
CREATE TABLE IF NOT EXISTS auctions (
 id INTEGER PRIMARY KEY AUTOINCREMENT, gift_name TEXT NOT NULL, emoji TEXT NOT NULL,
 highest_bid INTEGER NOT NULL DEFAULT 0, highest_user INTEGER, ends_at INTEGER NOT NULL,
 status TEXT NOT NULL DEFAULT 'active'
);
CREATE TABLE IF NOT EXISTS activity (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, message TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS bids (
 id INTEGER PRIMARY KEY AUTOINCREMENT, auction_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
 amount INTEGER NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
`);

const seedGifts = [
 ["Букет цветов","💐",2500000,"Обычный"],["Спорткар","🚘",1200000,"Эпический"],
 ["Наушники","🎧",650000,"Редкий"],["Ноутбук","💻",620000,"Редкий"],
 ["Шампанское","🍾",120000,"Обычный"],["Мишка","🧸",110000,"Обычный"],
 ["Сердце","💎",480000,"Редкий"],["Корона","👑",1100000,"Эпический"],
 ["Пончик","🍩",90000,"Обычный"],["Самолётик","🛩️",70000,"Обычный"],
 ["Шаурма","🌯",95000,"Обычный"],["Пельмени","🥟",100000,"Обычный"],
 ["Драники","🥔",90000,"Обычный"]
];
if (!db.prepare("SELECT COUNT(*) n FROM gifts").get().n) {
  const ins = db.prepare("INSERT INTO gifts(name,emoji,base_price,rarity) VALUES(?,?,?,?)");
  seedGifts.forEach(g => ins.run(...g));
}
if (!db.prepare("SELECT COUNT(*) n FROM auctions").get().n) {
  db.prepare("INSERT INTO auctions(gift_name,emoji,highest_bid,ends_at) VALUES(?,?,?,?)")
    .run("Коллекционные часы","⌚",820000,Date.now()+24*60*60*1000);
}

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({limit:"32kb"}));
app.use(session({
 secret: process.env.SESSION_SECRET || "replace-this-session-secret-before-deploy",
 resave:false, saveUninitialized:false,
 cookie:{ httpOnly:true, sameSite:"lax", secure:process.env.NODE_ENV==="production", maxAge:7*DAY }
}));
app.use(express.static(path.join(__dirname,"public")));
const authLimiter = rateLimit({windowMs:15*60*1000,limit:30,standardHeaders:true,legacyHeaders:false});

function csrf(req,res,next) {
 if (!req.session.csrf) req.session.csrf = crypto.randomBytes(24).toString("hex");
 res.locals.csrf = req.session.csrf; next();
}
app.use(csrf);
app.use((req,res,next)=>{
  if (req.path.startsWith("/api/") && !["GET","HEAD","OPTIONS"].includes(req.method)) {
    if (!req.get("X-CSRF-Token") || req.get("X-CSRF-Token") !== req.session.csrf) {
      return res.status(403).json({error:"Проверка безопасности не пройдена. Обновите страницу."});
    }
  }
  next();
});
function safeUser(u) { return {id:u.id,username:u.username,email:u.email,coins:u.coins,role:u.role}; }
function requireAuth(req,res,next) {
 const u = req.session.userId && db.prepare("SELECT * FROM users WHERE id=?").get(req.session.userId);
 if (!u) return res.status(401).json({error:"Сначала войдите в аккаунт"});
 if (u.banned) { req.session.destroy(()=>{}); return res.status(403).json({error:"Аккаунт заблокирован"}); }
 req.user=u; next();
}
function requireAdmin(req,res,next) { if(req.user.role!=="admin") return res.status(403).json({error:"Нет доступа"}); next(); }
function log(userId,message) { db.prepare("INSERT INTO activity(user_id,message) VALUES(?,?)").run(userId||null,message); }
function priceFor(gift) {
 const day = new Date().toISOString().slice(0,10);
 let h=0; for(const c of day+gift.id) h=(h*31+c.charCodeAt(0))>>>0;
 const delta=((h%2001)/10000)-0.1;
 return Math.max(100,Math.round(gift.base_price*(1+delta)));
}
app.get("/api/csrf",(req,res)=>res.json({token:req.session.csrf}));
app.get("/api/me",(req,res)=>{
 const u=req.session.userId && db.prepare("SELECT * FROM users WHERE id=?").get(req.session.userId);
 res.json({user:u&&!u.banned?safeUser(u):null,csrf:req.session.csrf});
});
app.post("/api/register",authLimiter,(req,res)=>{
 const {username,email,password}=req.body||{};
 if(!/^[a-zA-Z0-9_]{3,20}$/.test(username||"")) return res.status(400).json({error:"Ник: 3–20 символов, латиница, цифры или _"});
 if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email||"")) return res.status(400).json({error:"Проверьте email"});
 if(typeof password!=="string"||password.length<8) return res.status(400).json({error:"Пароль должен быть не короче 8 символов"});
 try {
  const hash=bcrypt.hashSync(password,12);
  const adminEmail=(process.env.ADMIN_EMAIL||"").toLowerCase();
  const role=adminEmail && email.toLowerCase()===adminEmail ? "admin":"user";
  const info=db.prepare("INSERT INTO users(username,email,password_hash,coins,role) VALUES(?,?,?,?,?)").run(username,email.toLowerCase(),hash,100000,role);
  req.session.userId=info.lastInsertRowid; log(info.lastInsertRowid,"зарегистрировался в Babki na veter");
  res.json({user:safeUser(db.prepare("SELECT * FROM users WHERE id=?").get(info.lastInsertRowid))});
 } catch(e) { res.status(409).json({error:"Этот ник или email уже занят"}); }
});
app.post("/api/login",authLimiter,(req,res)=>{
 const {email,password}=req.body||{};
 const u=db.prepare("SELECT * FROM users WHERE email=?").get(String(email||"").toLowerCase());
 if(!u||!bcrypt.compareSync(password||"",u.password_hash)) return res.status(401).json({error:"Неверный email или пароль"});
 if(u.banned) return res.status(403).json({error:"Аккаунт заблокирован"});
 req.session.userId=u.id; res.json({user:safeUser(u)});
});
app.post("/api/logout",(req,res)=>req.session.destroy(()=>res.json({ok:true})));
app.get("/api/dashboard",requireAuth,(req,res)=>{
 const gifts=db.prepare("SELECT * FROM gifts WHERE active=1 ORDER BY id").all().map(g=>({...g,price:priceFor(g)}));
 const top=db.prepare("SELECT username,coins FROM users WHERE banned=0 ORDER BY coins DESC LIMIT 5").all();
 const activity=db.prepare("SELECT a.message,a.created_at,u.username FROM activity a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT 8").all();
 const friends=db.prepare(`SELECT u.id,u.id AS friend_user_id,u.username,f.status,f.from_user FROM friendships f JOIN users u ON u.id=CASE WHEN f.from_user=? THEN f.to_user ELSE f.from_user END WHERE (f.from_user=? OR f.to_user=?)`).all(req.user.id,req.user.id,req.user.id);
 const auction=db.prepare("SELECT a.*,u.username bidder FROM auctions a LEFT JOIN users u ON u.id=a.highest_user WHERE a.status='active' ORDER BY a.id DESC LIMIT 1").get();
 const inventory=db.prepare("SELECT i.id,g.name,g.emoji,i.acquired_at FROM inventory i JOIN gifts g ON g.id=i.gift_id WHERE i.user_id=? ORDER BY i.id DESC LIMIT 30").all(req.user.id);
 res.json({user:safeUser(req.user),gifts,top,activity,friends,auction,inventory});
});
app.post("/api/wheel",requireAuth,(req,res)=>{
 const amount=Number(req.body.amount);
 if(!Number.isSafeInteger(amount)||amount<1000) return res.status(400).json({error:"Минимальная ставка — 1 000 монет"});
 const tx=db.transaction(()=>{
  const u=db.prepare("SELECT * FROM users WHERE id=?").get(req.user.id);
  if(u.coins<amount) throw new Error("Недостаточно монет");
  const r=Math.random()*100;
  let multiplier, label;
  if(r<68){multiplier=0;label="Ставка сгорела";}
  else if(r<83){multiplier=1.2;label="×1,2";}
  else if(r<93){multiplier=2;label="×2";}
  else if(r<98){multiplier=2.2;label="×2,2";}
  else {multiplier=3;label="×3";}
  const payout=Math.floor(amount*multiplier);
  db.prepare("UPDATE users SET coins=coins-?+? WHERE id=?").run(amount,payout,u.id);
  log(u.id,`${label}: ставка ${amount.toLocaleString("ru-RU")} монет, выплата ${payout.toLocaleString("ru-RU")}`);
  return {label,multiplier,payout,coins:db.prepare("SELECT coins FROM users WHERE id=?").get(u.id).coins};
 });
 try {res.json(tx());} catch(e){res.status(400).json({error:e.message});}
});
app.post("/api/gifts/:id/buy",requireAuth,(req,res)=>{
 const gift=db.prepare("SELECT * FROM gifts WHERE id=? AND active=1").get(Number(req.params.id));
 if(!gift) return res.status(404).json({error:"Подарок не найден"});
 const price=priceFor(gift);
 try {
  db.transaction(()=>{
   const u=db.prepare("SELECT coins FROM users WHERE id=?").get(req.user.id);
   if(u.coins<price) throw new Error("Недостаточно монет");
   db.prepare("UPDATE users SET coins=coins-? WHERE id=?").run(price,req.user.id);
   db.prepare("INSERT INTO inventory(user_id,gift_id) VALUES(?,?)").run(req.user.id,gift.id);
   log(req.user.id,`купил подарок «${gift.name}» за ${price.toLocaleString("ru-RU")} монет`);
  })();
  res.json({ok:true,price,coins:db.prepare("SELECT coins FROM users WHERE id=?").get(req.user.id).coins});
 } catch(e){res.status(400).json({error:e.message});}
});
app.get("/api/users/search",requireAuth,(req,res)=>{
 const q=String(req.query.q||"").trim().slice(0,30);
 if(q.length<2) return res.json({users:[]});
 const users=db.prepare("SELECT id,username FROM users WHERE username LIKE ? AND id<>? AND banned=0 LIMIT 10").all("%"+q+"%",req.user.id);
 res.json({users});
});
app.post("/api/friends/request",requireAuth,(req,res)=>{
 const id=Number(req.body.userId);
 if(!Number.isInteger(id)||id===req.user.id||!db.prepare("SELECT id FROM users WHERE id=? AND banned=0").get(id)) return res.status(400).json({error:"Пользователь не найден"});
 try {db.prepare("INSERT INTO friendships(from_user,to_user,status) VALUES(?,?,'pending')").run(req.user.id,id);res.json({ok:true});}
 catch(e){res.status(409).json({error:"Заявка уже существует"});}
});
app.post("/api/friends/accept",requireAuth,(req,res)=>{
 const id=Number(req.body.userId);
 const r=db.prepare("UPDATE friendships SET status='accepted' WHERE from_user=? AND to_user=? AND status='pending'").run(id,req.user.id);
 if(!r.changes) return res.status(404).json({error:"Заявка не найдена"});
 res.json({ok:true});
});
app.post("/api/auction/bid",requireAuth,(req,res)=>{
 const amount=Number(req.body.amount);
 const a=db.prepare("SELECT * FROM auctions WHERE status='active' ORDER BY id DESC LIMIT 1").get();
 if(!a||a.ends_at<=Date.now()) return res.status(400).json({error:"Аукцион завершён"});
 if(!Number.isSafeInteger(amount)||amount<=a.highest_bid) return res.status(400).json({error:"Ставка должна быть выше текущей"});
 try {
  db.transaction(()=>{
   const u=db.prepare("SELECT coins FROM users WHERE id=?").get(req.user.id);
   if(u.coins<amount) throw new Error("Недостаточно монет");
   if(a.highest_user) db.prepare("UPDATE users SET coins=coins+? WHERE id=?").run(a.highest_bid,a.highest_user);
   db.prepare("UPDATE users SET coins=coins-? WHERE id=?").run(amount,req.user.id);
   db.prepare("UPDATE auctions SET highest_bid=?,highest_user=?,ends_at=? WHERE id=?").run(amount,req.user.id,Math.max(a.ends_at,Date.now()+60*1000),a.id);
   db.prepare("INSERT INTO bids(auction_id,user_id,amount) VALUES(?,?,?)").run(a.id,req.user.id,amount);
   log(req.user.id,`сделал ставку ${amount.toLocaleString("ru-RU")} на аукционе`);
  })();
  res.json({ok:true});
 } catch(e){res.status(400).json({error:e.message});}
});
app.get("/api/admin",requireAuth,requireAdmin,(req,res)=>{
 res.json({
  users:db.prepare("SELECT id,username,email,coins,role,banned,created_at FROM users ORDER BY id DESC").all(),
  gifts:db.prepare("SELECT * FROM gifts ORDER BY id").all(),
  activity:db.prepare("SELECT a.*,u.username FROM activity a LEFT JOIN users u ON u.id=a.user_id ORDER BY a.id DESC LIMIT 100").all()
 });
});
app.post("/api/admin/coins",requireAuth,requireAdmin,(req,res)=>{
 const id=Number(req.body.userId), amount=Number(req.body.amount), action=req.body.action;
 if(!Number.isInteger(id)||!Number.isSafeInteger(amount)||amount<=0||!["add","remove"].includes(action)) return res.status(400).json({error:"Проверьте сумму и пользователя"});
 const u=db.prepare("SELECT * FROM users WHERE id=?").get(id); if(!u)return res.status(404).json({error:"Игрок не найден"});
 if(action==="remove"&&u.coins<amount)return res.status(400).json({error:"У игрока недостаточно монет"});
 db.prepare(`UPDATE users SET coins=coins ${action==="add"?"+":"-"} ? WHERE id=?`).run(amount,id);
 log(req.user.id,`${action==="add"?"начислил":"списал"} ${amount} монет пользователю ${u.username}`);
 res.json({ok:true});
});
app.post("/api/admin/ban",requireAuth,requireAdmin,(req,res)=>{
 const id=Number(req.body.userId); if(id===req.user.id)return res.status(400).json({error:"Нельзя заблокировать самого себя"});
 db.prepare("UPDATE users SET banned=? WHERE id=?").run(req.body.banned?1:0,id);
 log(req.user.id,`${req.body.banned?"заблокировал":"разблокировал"} пользователя #${id}`);res.json({ok:true});
});
app.post("/api/admin/gift",requireAuth,requireAdmin,(req,res)=>{
 const {id,name,emoji,base_price,rarity,active}=req.body;
 if(id) db.prepare("UPDATE gifts SET name=?,emoji=?,base_price=?,rarity=?,active=? WHERE id=?").run(name,emoji,Number(base_price),rarity,active?1:0,Number(id));
 else db.prepare("INSERT INTO gifts(name,emoji,base_price,rarity,active) VALUES(?,?,?,?,1)").run(name,emoji,Number(base_price),rarity);
 log(req.user.id,`изменил каталог подарков: ${name}`);res.json({ok:true});
});
app.use((err,req,res,next)=>{console.error(err);res.status(500).json({error:"Внутренняя ошибка сервера"});});
app.listen(PORT,()=>console.log(`Babki na veter listening on ${PORT}`));
