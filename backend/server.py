"""COS reference server: standard-library HTTP, SQLite, authenticated state transactions."""
import os,json,sqlite3,secrets,hashlib,hmac,time, pathlib
from http.server import ThreadingHTTPServer,BaseHTTPRequestHandler
ROOT=pathlib.Path(__file__).resolve().parents[1]
DB=os.environ.get('COS_DB',str(ROOT/'cos.sqlite3'))
PASSWORD=os.environ.get('COS_PASSWORD')

def connect():
 c=sqlite3.connect(DB,timeout=15); c.execute('PRAGMA journal_mode=WAL'); return c

def init():
 with connect() as c:
  c.executescript('CREATE TABLE IF NOT EXISTS workspace(id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, data TEXT NOT NULL); CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, expires INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, at TEXT DEFAULT CURRENT_TIMESTAMP, revision INTEGER, action TEXT); CREATE TABLE IF NOT EXISTS credentials(id INTEGER PRIMARY KEY CHECK(id=1), salt TEXT, digest TEXT);')
  if not c.execute('SELECT 1 FROM credentials').fetchone():
   if not PASSWORD or len(PASSWORD)<12: raise RuntimeError('Set COS_PASSWORD to at least 12 characters on first launch')
   salt=secrets.token_hex(16); c.execute('INSERT INTO credentials VALUES(1,?,?)',(salt,digest(PASSWORD,salt)))
def digest(p,s): return hashlib.pbkdf2_hmac('sha256',p.encode(),s.encode(),300000).hex()
def tokenhash(t): return hashlib.sha256(t.encode()).hexdigest()
class Handler(BaseHTTPRequestHandler):
 def reply(self,status,data,headers=()):
  b=json.dumps(data).encode(); self.send_response(status); self.send_header('Content-Type','application/json'); self.send_header('Cache-Control','no-store'); self.send_header('Content-Length',str(len(b)))
  for k,v in headers:self.send_header(k,v)
  self.end_headers();self.wfile.write(b)
 def auth(self,c):
  from http.cookies import SimpleCookie
  cookie=SimpleCookie(self.headers.get('Cookie','')); t=cookie.get('cos_session'); return bool(t and c.execute('SELECT 1 FROM sessions WHERE token=? AND expires>?',(tokenhash(t.value),int(time.time()))).fetchone())
 def body(self):
  n=int(self.headers.get('Content-Length','0'))
  if n<0 or n>5_000_000:raise ValueError('Invalid body size')
  return json.loads(self.rfile.read(n))
 def do_GET(self):
  if self.path=='/':
   b=(ROOT/'frontend/index.html').read_bytes();self.send_response(200);self.send_header('Content-Type','text/html; charset=utf-8');self.send_header('Content-Length',str(len(b)));self.end_headers();self.wfile.write(b);return
  with connect() as c:
   if not self.auth(c):return self.reply(401,{'error':'Sign in required'})
   if self.path=='/api/state':
    r=c.execute('SELECT revision,data FROM workspace WHERE id=1').fetchone();return self.reply(200,{'revision':r[0],'data':json.loads(r[1])} if r else {'revision':0,'data':None})
   if self.path=='/api/audit':return self.reply(200,{'records':c.execute('SELECT at,revision,action FROM audit ORDER BY id DESC LIMIT 100').fetchall()})
  self.reply(404,{'error':'Not found'})
 def do_POST(self):
  if self.headers.get('Content-Type','').split(';')[0]!='application/json':return self.reply(415,{'error':'JSON required'})
  try:
   data=self.body()
   with connect() as c:
    if self.path=='/api/login':
     salt,d=c.execute('SELECT salt,digest FROM credentials').fetchone()
     if not hmac.compare_digest(d,digest(str(data.get('password','')),salt)):return self.reply(401,{'error':'Invalid credentials'})
     t=secrets.token_urlsafe(32);c.execute('INSERT INTO sessions VALUES(?,?)',(tokenhash(t),int(time.time())+43200));c.commit();return self.reply(200,{'ok':True},[('Set-Cookie',f'cos_session={t}; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200')])
    if not self.auth(c):return self.reply(401,{'error':'Sign in required'})
    if self.path=='/api/state':
     state=data['data']; rev=data['revision']; validate(state);c.execute('BEGIN IMMEDIATE');r=c.execute('SELECT revision FROM workspace WHERE id=1').fetchone();current=r[0] if r else 0
     if rev!=current:return self.reply(409,{'error':'Another session changed data. Reload before continuing.'})
     c.execute('INSERT INTO workspace VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET revision=excluded.revision,data=excluded.data',(current+1,json.dumps(state,allow_nan=False)));c.execute('INSERT INTO audit(revision,action) VALUES(?,?)',(current+1,'Workspace saved'));c.commit();return self.reply(200,{'revision':current+1})
    if self.path=='/api/logout':
     from http.cookies import SimpleCookie
     t=SimpleCookie(self.headers.get('Cookie','')).get('cos_session');c.execute('DELETE FROM sessions WHERE token=?',(tokenhash(t.value),));c.commit();return self.reply(200,{'ok':True},[('Set-Cookie','cos_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict')])
   self.reply(404,{'error':'Not found'})
  except (ValueError,KeyError,TypeError,AttributeError) as e:self.reply(400,{'error':str(e)})
def validate(s):
 import math
 keys='products stock orders ledger purchases waste expenses vendors employees customers marketing quality assets tables settings business'.split()
 if not isinstance(s,dict) or any(not isinstance(s.get(k),list) for k in keys):raise ValueError('Invalid workspace')
 names=set()
 for x in s['stock']:
  if x['name'] in names:raise ValueError('Duplicate ingredient')
  names.add(x['name'])
  for k in ('qty','cost','min'):
   if not isinstance(x[k],(int,float)) or not math.isfinite(x[k]) or x[k]<0:raise ValueError('Invalid stock value')
 for p in s['products']:
  if not isinstance(p['price'],(int,float)) or not math.isfinite(p['price']) or p['price']<0:raise ValueError('Invalid price')
  for n,q in p['recipe'].items():
   if n not in names or not isinstance(q,(int,float)) or not math.isfinite(q) or q<=0:raise ValueError('Invalid recipe')
if __name__=='__main__':
 init();host=os.environ.get('COS_HOST','127.0.0.1');port=int(os.environ.get('COS_PORT','8000'));print(f'COS listening on http://{host}:{port}',flush=True);ThreadingHTTPServer((host,port),Handler).serve_forever()
