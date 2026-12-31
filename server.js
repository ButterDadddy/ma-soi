const http=require('node:http'), fs=require('node:fs'), os=require('node:os')
const {randomInt,randomUUID,scryptSync}=require('node:crypto')
const file=__dirname+'/game.json', sessions=new Map(), attempts=new Map()
const norm=s=>s.normalize('NFD').replace(/\p{M}/gu,'').replace(/đ/gi,'d').trim().replace(/\s+/g,' ').toLowerCase()
function member(name,code){
  const id=randomUUID()
  return {name,id,hash:scryptSync(code.toUpperCase(),id,32).toString('hex')}
}
function save(next){
  fs.writeFileSync(file+'.tmp',JSON.stringify(next))
  fs.renameSync(file+'.tmp',file)
  db=next
}

const password=process.env.ADMIN_PASSWORD
if(!password||password.length<16)throw Error('Set ADMIN_PASSWORD')
const seed=JSON.parse(Buffer.from(process.env.PLAYERS,'base64').toString())
let db=fs.existsSync(file)?JSON.parse(fs.readFileSync(file)):{round:0,cards:null,people:seed}
const crypto=require('node:crypto')
const key=crypto.createHash('sha256').update(password).digest()
function backup(){
 const iv=crypto.randomBytes(12),c=crypto.createCipheriv('aes-256-gcm',key,iv)
 return Buffer.concat([iv,c.update(JSON.stringify(db)),c.final(),c.getAuthTag()]).toString('base64')
}
function restore(value){
 const b=Buffer.from(value,'base64'),c=crypto.createDecipheriv('aes-256-gcm',key,b.subarray(0,12))
 c.setAuthTag(b.subarray(-16))
 save(JSON.parse(Buffer.concat([c.update(b.subarray(12,-16)),c.final()]).toString()))
}
const username=s=>s.trim().toLowerCase()
const portrait=Buffer.from(fs.readFileSync(__dirname+'/roles.b64','utf8'),'base64')
const url=process.env.RENDER_EXTERNAL_URL
const roles=['Ma sói','Dân làng','Tiên tri','Bảo vệ','Phù thủy','Thợ săn']
const server=http.createServer(async(req,res)=>{
  res.setHeader('Cache-Control','no-store')
  res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'")
  function send(data,status=200){
    res.writeHead(status,{'Content-Type':'application/json'})
    res.end(JSON.stringify(data))
  }
  const fail=(error,status=400)=>send({error},status)
  try{
    if(req.url==='/roles.png'&&req.method==='GET'){
      res.setHeader('Content-Type','image/jpeg')
      res.setHeader('Cache-Control','private, max-age=86400')
      return res.end(portrait)
    }
    if(req.url==='/'&&req.method==='GET'){
      res.setHeader('Content-Type','text/html; charset=utf-8')
      return res.end(fs.readFileSync(__dirname+'/index.html'))
    }
    if(req.url!='/api'||req.method!='POST'||req.headers['content-type']!='application/json'||(req.headers.origin&&req.headers.origin!==url))return fail('Yêu cầu không hợp lệ',403)
    let raw=''
    req.setEncoding('utf8')
    for await(const part of req){raw+=part;if(raw.length>262144)return fail('Dữ liệu quá dài')}
    const {action,name='',display='',code='',token,id,ids,counts}=JSON.parse(raw)
    const ip=(req.headers['x-forwarded-for']||req.socket.remoteAddress).split(',').pop().trim()
    if(action==='login'){
      if((attempts.get(ip)||0)>=15)return fail('Thử lại sau một phút.')
      attempts.set(ip,(attempts.get(ip)||0)+1)
      const p=db.people.find(x=>x.login===username(name))
      let user
      if(norm(name)==='admin'&&code===password){
        user='admin'
      }else if(p&&scryptSync(code.trim().toUpperCase(),p.id,32).toString('hex')===p.hash)user=p.id
      else return fail('Sai tên đăng nhập hoặc mật khẩu.')
      attempts.delete(ip)
      const key=randomUUID()
      sessions.set(key,{user,until:Date.now()+12*3600000})
      return send({token:key})
    }
    if(action==='logout'){sessions.delete(token);return send({})}
    const session=sessions.get(token)
    if(!session||session.until<Date.now())return fail('Hãy đăng nhập lại.',401)
    const {people,cards,round}=db
    if(session.user!=='admin'){
      const p=people.find(x=>x.id===session.user)
      if(!p)return fail('Tài khoản đã bị xóa.',401)
      if(!['state','reveal'].includes(action))return fail('Không có quyền.',403)
      const card=cards?.[p.id]
      return send({name:p.name,round,active:!!cards,playing:!!card,card:action==='reveal'?card:undefined})
    }
    if(action==='restore'&&!cards&&!round){restore(code);return send({})}
    if(action==='state')return send({snapshot:fs.existsSync(file)?backup():null,admin:true,round,roles,active:!!cards,links:[url],people:people.map(({name,id,login})=>({name,id,login,playing:!!cards?.[id],role:cards?.[id]}))})
    if(action==='end'&&cards)save({...db,cards:null})
    else if(cards)return fail('Hãy kết thúc ván hiện tại trước.')
    else if(action==='add'){
      const login=username(name)
      if(!login||login.length>128||/\s/.test(login)||display.length>70||!/^[-a-z0-9_]{3,32}$/i.test(code))return fail('Nhập user đăng nhập không có khoảng trắng và mã nhân viên từ 3 đến 32 ký tự.')
      if(norm(name)==='admin'||people.some(p=>p.login===login))return fail('User đăng nhập đã tồn tại.')
      save({...db,people:[...people,{...member(display.trim()||login,code),login}]})
    }else if(action==='remove')save({...db,people:people.filter(p=>p.id!==id)})
    else if(action==='deal'){
      if(!Array.isArray(ids)||ids.length<3||new Set(ids).size!==ids.length||!ids.every(i=>people.some(p=>p.id===i))||
        !Array.isArray(counts)||counts.length!==roles.length||!counts.every(n=>Number.isInteger(n)&&n>=0&&n<=ids.length)||
        counts.reduce((a,b)=>a+b,0)!==ids.length||!counts[0]||counts[0]*2>=ids.length)return fail('Cần ít nhất 3 người, đủ bài và số sói từ 1 đến dưới nửa làng.')
      const deck=roles.flatMap((r,i)=>Array(counts[i]).fill(r))
      for(let i=deck.length-1;i>0;i--){
        const j=randomInt(i+1)
        ;[deck[i],deck[j]]=[deck[j],deck[i]]
      }
      save({...db,round:round+1,cards:Object.fromEntries(ids.map((i,k)=>[i,deck[k]]))})
    }else return fail('Thao tác không hợp lệ.')
    send({})
  }catch(e){console.error(e.message);fail('Không xử lý được yêu cầu. Kiểm tra máy quản trò.')}
})
setInterval(()=>{attempts.clear();for(const [k,s] of sessions)if(s.until<Date.now())sessions.delete(k)},60000).unref()
server.listen(Number(process.env.PORT||10000),'0.0.0.0')
