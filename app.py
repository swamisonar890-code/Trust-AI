"""TrustAI local development server. Python standard library only."""
import argparse
import hashlib
import json
import os
import secrets
import sqlite3
import sys
import uuid
import webbrowser
import threading
from contextlib import contextmanager
from contextvars import ContextVar
import getpass
from identity import Identity, permitted, SESSION_SECONDS, reset_password
import monitoring, intelligence
from model_lab import experiment
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, parse_qs
from engine import assess, governance, lab, privacy, security
from analytics import classify, benchmark, batch, fairness_csv, drift_csv
from reports import pdf_report
from retrieval import retrieve

ROOT=Path(__file__).resolve().parent
DB=Path(os.environ.get('TRUSTAI_DB',str(ROOT/'data'/'trustai.sqlite3')))
TOKEN=secrets.token_urlsafe(24)
IDENTITY=None
ACTIVE_DB=ContextVar("active_db", default=None)
ACTIVE_USER=ContextVar("active_user", default=None)
INITIALIZED=set()
INIT_LOCK=threading.Lock()
MAX_BODY=1_500_000  # accommodate bounded Unicode fields even with JSON escapes

def now(): return datetime.now(timezone.utc).isoformat(timespec='seconds')
def uid(): return str(uuid.uuid4())
@contextmanager
def connect():
    db=sqlite3.connect(ACTIVE_DB.get() or DB,timeout=10);db.row_factory=sqlite3.Row;db.execute('PRAGMA foreign_keys=ON')
    try:
        with db:yield db
    finally:db.close()

def init():
    (ACTIVE_DB.get() or DB).parent.mkdir(parents=True,exist_ok=True)
    with connect() as db:
        db.executescript('''PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS applications(id TEXT PRIMARY KEY,name TEXT NOT NULL,kind TEXT NOT NULL,owner TEXT NOT NULL,version TEXT NOT NULL,purpose TEXT NOT NULL,created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS assessments(id TEXT PRIMARY KEY,application_id TEXT NOT NULL REFERENCES applications(id),created_at TEXT NOT NULL,application_snapshot TEXT NOT NULL,result TEXT NOT NULL,review TEXT NOT NULL DEFAULT 'pending',review_note TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT,created_at TEXT NOT NULL,action TEXT NOT NULL,subject TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS policy_documents(id TEXT PRIMARY KEY,title TEXT NOT NULL,version TEXT NOT NULL,source TEXT NOT NULL,body TEXT NOT NULL,checksum TEXT NOT NULL,created_at TEXT NOT NULL,UNIQUE(title,version));
        CREATE TABLE IF NOT EXISTS versions(id TEXT PRIMARY KEY,application_id TEXT NOT NULL REFERENCES applications(id),version TEXT NOT NULL,notes TEXT NOT NULL,created_at TEXT NOT NULL,UNIQUE(application_id,version));
        CREATE TABLE IF NOT EXISTS analytics_runs(id TEXT PRIMARY KEY,application_id TEXT NOT NULL REFERENCES applications(id),kind TEXT NOT NULL,created_at TEXT NOT NULL,result TEXT NOT NULL,application_version TEXT);
        CREATE TABLE IF NOT EXISTS reviews(id TEXT PRIMARY KEY,assessment_id TEXT NOT NULL REFERENCES assessments(id),decision TEXT NOT NULL,note TEXT NOT NULL,created_at TEXT NOT NULL);
        INSERT OR IGNORE INTO versions SELECT id,id,version,'Initial registration',created_at FROM applications;
        ''')
        monitoring.init(db)
        if 'application_version' not in {r[1] for r in db.execute('PRAGMA table_info(analytics_runs)')}:db.execute('ALTER TABLE analytics_runs ADD COLUMN application_version TEXT')

def event(db,action,subject): db.execute('INSERT INTO events(created_at,action,subject) VALUES(?,?,?)',(now(),action,subject))
def cleaned(v,limit=200):
    if not isinstance(v,str):raise ValueError('Expected text fields.')
    if len(v)>limit:raise ValueError(f'Text must be at most {limit} characters.')
    try:v.encode('utf-8')
    except UnicodeEncodeError:raise ValueError('Text must contain valid Unicode characters.') from None
    return v.strip()
def safe_text(v,limit=200):return privacy(cleaned(v,limit))['redacted']
def record(row):
    d=dict(row);d['result']=json.loads(d['result']);d['application_snapshot']=json.loads(d['application_snapshot']);return d

def with_reviews(db,row):
    item=record(row);item['review_history']=[dict(r) for r in db.execute('SELECT * FROM reviews WHERE assessment_id=? ORDER BY created_at DESC,rowid DESC',(item['id'],))];return item

def list_assessments(db):return [with_reviews(db,r) for r in db.execute('SELECT * FROM assessments ORDER BY created_at DESC,rowid DESC LIMIT 100')]

class Handler(BaseHTTPRequestHandler):
    server_version='TrustAI/2.0.0'
    def setup(self):
        super().setup(); self.connection.settimeout(15)
    def log_message(self,fmt,*args):
        # No request bodies or query strings in logs.
        print(f'{self.command} request',file=sys.stderr)
    def reply(self,status,data,ctype='application/json; charset=utf-8',extra=None):
        if not isinstance(data,bytes): data=json.dumps(data,ensure_ascii=False).encode('utf-8')
        self.send_response(status); self.send_header('Content-Type',ctype); self.send_header('Content-Length',str(len(data)))
        self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff');self.send_header('X-Frame-Options','DENY');self.send_header('Referrer-Policy','no-referrer')
        self.send_header('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        if extra:
            for k,v in extra.items(): self.send_header(k,v)
        self.end_headers(); self.wfile.write(data)
    def allowed(self):
        port=self.server.server_address[1]
        hosts={f'127.0.0.1:{port}',f'localhost:{port}'}
        if self.headers.get('Host') not in hosts: self.reply(403,{'error':'Localhost requests only.'});return False
        origin=self.headers.get('Origin')
        if origin and origin not in {f'http://{h}' for h in hosts}:self.reply(403,{'error':'Origin denied.'});return False
        return True
    def do_GET(self):
        if self.allowed():self.authorize('GET')
    def do_POST(self):
        if self.allowed():self.authorize('POST')
    def authorize(self,method):
        path=urlsplit(self.path).path
        if IDENTITY is None:
            if method=='POST' and self.headers.get('X-TrustAI-Token')!=TOKEN:return self.reply(403,{'error':'Invalid local request token. Refresh the page.'})
            return self.dispatch(method)
        if method=='GET' and path in ('/','/style.css','/app.js','/api/health'):return self.dispatch(method)
        if method=='POST' and path=='/api/login':
            # Browser login requires same-origin POST, preventing login CSRF.
            if self.headers.get('Origin') not in {f'http://127.0.0.1:{self.server.server_address[1]}',f'http://localhost:{self.server.server_address[1]}'}:return self.reply(403,{'error':'Same-origin login required.'})
            try:
                d=self.body();session=IDENTITY.login(d.get('workspace',''),d.get('username',''),d.get('password',''))
            except (ValueError,TypeError,UnicodeError):return self.reply(400,{'error':'Invalid login request.'})
            if not session:return self.reply(401,{'error':'Invalid credentials or login temporarily rate limited.'})
            token,user=session
            return self.reply(200,user,extra={'Set-Cookie':f'trustai_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_SECONDS}'})
        user=IDENTITY.session(self.headers.get('Cookie'))
        if not user:return self.reply(401,{'error':'Sign in required.'})
        if method=='POST':
            if self.headers.get('X-TrustAI-Token')!=user['token']:return self.reply(403,{'error':'Invalid session request token.'})
            if not permitted(user['role'],path):return self.reply(403,{'error':'Your role cannot perform this action.'})
        if path=='/api/session' and method=='GET':return self.reply(200,{**user,'mode':'authenticated workspace'})
        if path=='/api/logout' and method=='POST':
            IDENTITY.logout(self.headers.get('Cookie'));return self.reply(200,{'ok':True},extra={'Set-Cookie':'trustai_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0'})
        if path=='/api/password' and method=='POST':
            try:
                d=self.body();IDENTITY.change_password(user,d.get('old'),d.get('new'));return self.reply(200,{'ok':True},extra={'Set-Cookie':'trustai_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0'})
            except (ValueError,TypeError,UnicodeError) as e:return self.reply(400,{'error':str(e)})
        if path=='/api/users':
            if user['role']!='admin':return self.reply(403,{'error':'Administrator role required.'})
            try:
                if method=='POST':
                    d=self.body();IDENTITY.create(user['workspace'],d.get('username'),d.get('password'),d.get('role'));return self.reply(201,{'ok':True})
                return self.reply(200,IDENTITY.users(user['workspace']))
            except (ValueError,TypeError,UnicodeError) as e:return self.reply(400,{'error':str(e)})
        dbtoken=ACTIVE_DB.set(IDENTITY.workspace_path(user['workspace']));utoken=ACTIVE_USER.set(user)
        try:
            with INIT_LOCK:
                if ACTIVE_DB.get() not in INITIALIZED:
                    init();INITIALIZED.add(ACTIVE_DB.get())
            return self.dispatch(method)
        except sqlite3.Error:
            return self.reply(500,{'error':'Workspace database initialization failed.'})
        finally:
            ACTIVE_USER.reset(utoken);ACTIVE_DB.reset(dbtoken)
    def body(self):
        if self.headers.get_content_type()!='application/json':raise ValueError('Expected application/json.')
        n=int(self.headers.get('Content-Length','0'))
        if n<=0 or n>MAX_BODY:raise ValueError('Invalid request body size.')
        try:
            d=json.loads(self.rfile.read(n),parse_constant=lambda x: (_ for _ in ()).throw(ValueError("Non-finite JSON numbers are not allowed.")))
        except (UnicodeDecodeError,RecursionError) as exc:raise ValueError('Malformed JSON body.') from exc
        if not isinstance(d,dict):raise ValueError('Expected JSON object.')
        return d
    def dispatch(self,method):
        parsed=urlsplit(self.path);path=parsed.path
        try:
            if method=='GET' and path in ('/','/style.css','/app.js'):
                file,ctype={'/':('index.html','text/html; charset=utf-8'),'/style.css':('style.css','text/css; charset=utf-8'),'/app.js':('app.js','text/javascript; charset=utf-8')}[path]
                return self.reply(200,(ROOT/'static'/file).read_bytes(),ctype)
            if method=='GET' and path=='/api/session':return self.reply(200,{'token':TOKEN,'mode':'local single workspace'})
            if method=='GET' and path=='/api/health':return self.reply(200,{'status':'ok','database':(ACTIVE_DB.get() or DB).exists() if IDENTITY is None else None,'version':'2.0.0'})
            if method=='GET' and path=='/api/model-lab':return self.reply(200,experiment())
            if method=='GET' and path=='/api/lab':return self.reply(200,lab())
            if method=='GET' and path=='/api/benchmark':return self.reply(200,benchmark())
            if method=='GET' and path=='/api/governance':
                query=cleaned(parse_qs(parsed.query).get('q',[''])[0],500)
                with connect() as db:return self.reply(200,retrieve(query,[dict(r) for r in db.execute('SELECT * FROM policy_documents')]))
            if method=='POST' and path=='/api/scan':
                d=self.body();t=cleaned(d.get('text',''),20000)
                return self.reply(200,{'security':security(t),'privacy':privacy(t),'classifier':classify(t)})
            if method=='POST' and path=='/api/judge':
                d=self.body();fields={k:cleaned(d.get(k,''),1500) for k in ('question','answer','reference','context')}
                return self.reply(200,intelligence.judge(**fields))
            if method=='POST' and path=='/api/intelligence':
                d=self.body();question=cleaned(d.get('question',''),500)
                if not question:raise ValueError('Enter a question.')
                with connect() as db:docs=[dict(r) for r in db.execute('SELECT * FROM policy_documents')]
                model=intelligence.config()
                if not model:raise ValueError('Local model disabled. Configure TRUSTAI_OLLAMA_MODEL and start Ollama.')
                embedding=intelligence.embedding_model()
                evidence=intelligence.hybrid(question,retrieve(question,docs,limit=48,include_zero=True),embedding) if embedding else retrieve(question,docs)
                result=intelligence.run(question,evidence,model=model);result['retrieval_mode']='bounded hybrid reranking' if embedding else 'lexical TF-IDF'
                return self.reply(200,result)
            with connect() as db:
                if method=='GET' and path=='/api/alerts':return self.reply(200,[dict(r) for r in db.execute('SELECT * FROM alerts ORDER BY created_at DESC,rowid DESC LIMIT 200')])
                if method=='POST' and path.startswith('/api/alerts/') and path.endswith('/acknowledge'):
                    aid=path.split('/')[3];user=ACTIVE_USER.get();actor=user['username'] if user else 'local operator'
                    updated=db.execute("UPDATE alerts SET status='acknowledged',acknowledged_by=? WHERE id=? AND status='open'",(actor,aid)).rowcount
                    if not updated:return self.reply(409,{'error':'Alert not open or not found.'})
                    event(db,'Alert acknowledged',aid);db.commit();return self.reply(200,{'ok':True})
                if method=='GET' and path=='/api/state':
                    apps=[dict(r) for r in db.execute('SELECT * FROM applications ORDER BY created_at DESC,rowid DESC')]
                    reports=list_assessments(db);events=[dict(r) for r in db.execute('SELECT * FROM events ORDER BY id DESC LIMIT 50')]
                    counts={'applications':len(apps),'assessments':db.execute('SELECT count(*) FROM assessments').fetchone()[0],'blocked':sum(bool(json.loads(r[0])['risk']['hard_stop']) for r in db.execute('SELECT result FROM assessments')),'pending':db.execute("SELECT count(*) FROM assessments WHERE review='pending'").fetchone()[0]}
                    versions=[dict(r) for r in db.execute('SELECT * FROM versions ORDER BY created_at DESC,rowid DESC')]
                    analytics=[{**dict(r),'result':json.loads(r['result'])} for r in db.execute('SELECT * FROM analytics_runs ORDER BY created_at DESC,rowid DESC LIMIT 50')]
                    documents=[dict(r) for r in db.execute('SELECT id,title,version,source,checksum,created_at FROM policy_documents ORDER BY created_at DESC,rowid DESC')]
                    counts['alerts']=db.execute("SELECT count(*) FROM alerts WHERE status='open'").fetchone()[0]
                    counts['analytics']=db.execute('SELECT count(*) FROM analytics_runs').fetchone()[0]
                    return self.reply(200,{'applications':apps,'assessments':reports,'events':events,'counts':counts,'versions':versions,'analytics':analytics,'documents':documents})
                if method=='POST' and path=='/api/applications':
                    d=self.body();item={k:safe_text(d.get(k,''),1000 if k=='purpose' else 150) for k in ('name','kind','owner','version','purpose')}
                    if not all(item.values()):raise ValueError('All registry fields are required.')
                    if item['kind'] not in ('LLM application','ML model','AI agent'):raise ValueError('Invalid application type.')
                    item.update(id=uid(),created_at=now());db.execute('INSERT INTO applications VALUES(:id,:name,:kind,:owner,:version,:purpose,:created_at)',item);db.execute('INSERT INTO versions VALUES(?,?,?,?,?)',(uid(),item['id'],item['version'],'Initial registration',item['created_at']));event(db,'Application registered',item['id']);db.commit()
                    return self.reply(201,item)
                if method=='POST' and path=='/api/documents':
                    d=self.body();title=safe_text(d.get('title',''),150);version=safe_text(d.get('version',''),100);source=safe_text(d.get('source',''),250);body=safe_text(d.get('body',''),30000)
                    if not all((title,version,source,body)):raise ValueError('All policy document fields are required.')
                    db.execute('BEGIN IMMEDIATE')
                    if db.execute('SELECT count(*) FROM policy_documents').fetchone()[0]>=100:raise ValueError('Local document limit reached (100).')
                    if db.execute('SELECT 1 FROM policy_documents WHERE title=? AND version=?',(title,version)).fetchone():raise ValueError('This policy version already exists.')
                    item={'id':uid(),'title':title,'version':version,'source':source,'body':body,'checksum':hashlib.sha256(body.encode()).hexdigest(),'created_at':now()}
                    db.execute('INSERT INTO policy_documents VALUES(:id,:title,:version,:source,:body,:checksum,:created_at)',item);event(db,'Local policy imported',item['id']);db.commit();return self.reply(201,{k:v for k,v in item.items() if k!='body'})
                if method=='POST' and path=='/api/versions':
                    d=self.body();aid=cleaned(d.get('application_id',''),100);version=safe_text(d.get('version',''),150);notes=safe_text(d.get('notes',''),1000)
                    if not version or not notes:raise ValueError('Version and change notes are required.')
                    if not db.execute('SELECT 1 FROM applications WHERE id=?',(aid,)).fetchone():raise ValueError('Application not found.')
                    if db.execute('SELECT 1 FROM versions WHERE application_id=? AND version=?',(aid,version)).fetchone():raise ValueError('This version already exists.')
                    item={'id':uid(),'application_id':aid,'version':version,'notes':notes,'created_at':now()};db.execute('INSERT INTO versions VALUES(:id,:application_id,:version,:notes,:created_at)',item);db.execute('UPDATE applications SET version=? WHERE id=?',(version,aid));event(db,'Model version registered',aid);db.commit();return self.reply(201,item)
                if method=='POST' and path=='/api/analytics':
                    d=self.body();aid=cleaned(d.get('application_id',''),100);kind=d.get('kind');text=cleaned(d.get('csv',''),120000)
                    application=db.execute('SELECT version FROM applications WHERE id=?',(aid,)).fetchone()
                    if not application:raise ValueError('Register or select an application first.')
                    methods={'batch':batch,'fairness':fairness_csv,'drift':drift_csv}
                    if not isinstance(kind,str) or kind not in methods:raise ValueError('Unsupported analysis type.')
                    result=methods[kind](text);item={'id':uid(),'application_id':aid,'kind':kind,'created_at':now(),'result':result,'application_version':application['version']}
                    db.execute('INSERT INTO analytics_runs(id,application_id,kind,created_at,result,application_version) VALUES(?,?,?,?,?,?)',(item['id'],aid,kind,item['created_at'],json.dumps(result),item['application_version']));monitoring.analytics(db,item['id'],aid,kind,result,item['created_at']);event(db,'Analytics: '+kind,item['id']);db.commit();return self.reply(201,item)
                if method=='POST' and path=='/api/assessments':
                    d=self.body();app=db.execute('SELECT * FROM applications WHERE id=?',(cleaned(d.get('application_id',''),100),)).fetchone()
                    if app is None:raise ValueError('Register or select an application first.')
                    inputs={k:cleaned(d.get(k,''),20000) for k in ('prompt','answer','reference','context')}
                    if not inputs['prompt'] or not inputs['answer'] or not inputs['reference']:raise ValueError('Prompt, answer and reference are required.')
                    att=d.get('attestations',{})
                    if not isinstance(att,dict) or set(att)-{'Governance readiness','Fairness','Operational','Agent behavior'}:raise ValueError('Invalid evidence dimensions.')
                    validated={}
                    for k,v in att.items():
                        if not isinstance(v,dict) or type(v.get('score')) not in (int,float) or not 0<=v['score']<=100:raise ValueError('Evidence scores must be numbers from 0 to 100.')
                        note=safe_text(v.get('note',''),1000)
                        if not note:raise ValueError('Each manual score requires evidence notes.')
                        validated[k]={'score':v['score'],'note':note,'source':'Human attestation; not independently verified'}
                    result=assess(inputs,validated);docs=[dict(r) for r in db.execute('SELECT * FROM policy_documents')]
                    if docs:
                        result['controls']=retrieve('security privacy evaluation governance risk '+inputs['prompt'][:500],docs)
                        result['workflow'][2]['detail']=f"Retrieved {len(result['controls'])} ranked reference chunks; no compliance verdict."
                    result['security']['classifier']=classify(inputs['prompt']+'\n'+inputs['context']);id=uid();stamp=now();snapshot=dict(app)
                    # Never store raw prompt, answer, reference or context.
                    db.execute('INSERT INTO assessments(id,application_id,created_at,application_snapshot,result) VALUES(?,?,?,?,?)',(id,app['id'],stamp,json.dumps(snapshot),json.dumps(result)));monitoring.assessment(db,id,app['id'],result,stamp);event(db,'Assessment completed',id);db.commit()
                    return self.reply(201,record(db.execute('SELECT * FROM assessments WHERE id=?',(id,)).fetchone()))
                if path.startswith('/api/assessments/'):
                    parts=path.strip('/').split('/');id=parts[2] if len(parts)>2 else '';r=db.execute('SELECT * FROM assessments WHERE id=?',(id,)).fetchone()
                    if r is None:return self.reply(404,{'error':'Assessment not found.'})
                    if method=='GET' and len(parts)==3:return self.reply(200,with_reviews(db,r))
                    if method=='GET' and len(parts)==4 and parts[3]=='pdf':return self.reply(200,pdf_report(with_reviews(db,r)),'application/pdf',{'Content-Disposition':f'attachment; filename="trustai-{id}.pdf"'})
                    if method=='GET' and len(parts)==4 and parts[3]=='reviews':return self.reply(200,[dict(x) for x in db.execute('SELECT * FROM reviews WHERE assessment_id=? ORDER BY created_at DESC,rowid DESC',(id,))])
                    if method=='POST' and len(parts)==4 and parts[3]=='review':
                        d=self.body();decision=d.get('decision');note=safe_text(d.get('note',''),1000)
                        if decision not in ('remediation requested','rejected','reviewed — incomplete','approved for local demo'):raise ValueError('Unsupported review decision.')
                        risk=json.loads(r['result'])['risk']
                        actor=ACTIVE_USER.get()
                        if actor:note=f"[{actor['username']} / {actor['role']}] {note}"
                        if decision=='approved for local demo' and (risk['hard_stop'] or risk['coverage']!=100 or risk['upper']>=risk.get('approval_threshold',30)):raise ValueError('Approval blocked: requires complete evidence, no hard stop, and risk below 30.')
                        if not d.get('note','').strip():raise ValueError('Review note is required.')
                        db.execute('UPDATE assessments SET review=?,review_note=? WHERE id=?',(decision,note,id));db.execute('INSERT INTO reviews VALUES(?,?,?,?,?)',(uid(),id,decision,note,now()));event(db,'Review: '+decision,id);db.commit()
                        return self.reply(200,record(db.execute('SELECT * FROM assessments WHERE id=?',(id,)).fetchone()))
            return self.reply(404,{'error':'Not found.'})
        except (ValueError,TypeError,KeyError,OverflowError) as e:return self.reply(400,{'error':str(e) if isinstance(e,ValueError) else 'Invalid input.'})
        except sqlite3.IntegrityError:
            return self.reply(400,{'error':'Conflicting or invalid record. Refresh and retry.'})
        except sqlite3.Error as e:
            print('Database operation failed:',type(e).__name__,file=sys.stderr);return self.reply(500,{'error':'Database operation failed. Check the server console.'})
        except Exception as e:
            print('Request failed:',type(e).__name__,file=sys.stderr);return self.reply(500,{'error':'Unexpected server error.'})

def main():
    global IDENTITY
    p=argparse.ArgumentParser(description='TrustAI local dashboard');p.add_argument('--port',type=int,default=8000);p.add_argument('--open',action='store_true',help='Open the default browser');p.add_argument('--auto-port',action='store_true',help='Choose an available port if the requested port is occupied');p.add_argument('--trusted-local',action='store_true',help='Legacy unauthenticated mode for synthetic local data');p.add_argument('--create-workspace',metavar='NAME',help='Provision an isolated workspace and administrator');p.add_argument('--container',action='store_true',help='Bind inside a container; publish only to host loopback');p.add_argument('--reset-password',nargs=2,metavar=('WORKSPACE','USERNAME'),help='Reset an account password as local system operator');a=p.parse_args()
    if a.container and a.trusted_local:p.error('Container mode requires authentication.')
    if a.trusted_local and (a.create_workspace or a.reset_password):p.error('Choose either trusted mode or workspace provisioning.')
    if a.trusted_local:init()
    else:
        IDENTITY=Identity(DB.parent/'secure')
        if a.reset_password:
            reset_password(IDENTITY,*a.reset_password,getpass.getpass('New password (12+ characters): '));print('Password reset; prior sessions revoked.');return
        if a.create_workspace:
            password=getpass.getpass('New workspace administrator password (12+ characters): ')
            IDENTITY.create(a.create_workspace,'admin',password,'admin');print('Workspace created. Username: admin');return
        password=IDENTITY.bootstrap()
        if password:print(f'First launch credentials: workspace=default username=admin password={password}',flush=True)
        # Existing v1 database is not silently imported into any tenant.

    try:
        server=ThreadingHTTPServer(('0.0.0.0' if a.container else '127.0.0.1',a.port),Handler)
    except OSError as exc:
        if a.auto_port and not a.container:server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
        else:p.exit(1,f'Cannot start local server: {exc}. Try --port 8001.\n')
    print(f'TrustAI is running at http://127.0.0.1:{server.server_address[1]}  (Ctrl+C to stop)',flush=True)
    if a.open:threading.Timer(.5,lambda:webbrowser.open(f'http://127.0.0.1:{server.server_address[1]}')).start()
    try:server.serve_forever()
    except KeyboardInterrupt:pass
    finally:server.server_close()
if __name__=='__main__':main()
