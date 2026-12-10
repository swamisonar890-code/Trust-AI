"""Local identity store. Separate SQLite workspace files provide tenant isolation."""
import hashlib, hmac, re, secrets, sqlite3, time
from contextlib import contextmanager
from pathlib import Path
from http.cookies import SimpleCookie, CookieError

ROLES={'admin','engineer','security','compliance','auditor','viewer'}
ITERATIONS=600_000
SESSION_SECONDS=8*3600

def slug(value):
    if not isinstance(value,str) or not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,39}',value):
        raise ValueError('Use 1–40 lowercase letters, numbers, underscores or hyphens.')
    return value

def password_hash(password,salt):
    if not isinstance(password,str) or not 12<=len(password)<=256:
        raise ValueError('Password must contain 12–256 characters.')
    return hashlib.pbkdf2_hmac('sha256',password.encode(),salt,ITERATIONS).hex()

def digest(token):return hashlib.sha256(token.encode()).hexdigest()

class Identity:
    def __init__(self,root):
        self.root=Path(root);self.root.mkdir(parents=True,exist_ok=True)
        self.path=self.root/'identity.sqlite3'
        with self.connect() as db:
            db.executescript('''CREATE TABLE IF NOT EXISTS users(workspace TEXT, username TEXT, role TEXT NOT NULL, salt TEXT NOT NULL, password TEXT NOT NULL, PRIMARY KEY(workspace,username));
            CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, workspace TEXT NOT NULL, username TEXT NOT NULL, csrf TEXT NOT NULL, expires INTEGER NOT NULL, FOREIGN KEY(workspace,username) REFERENCES users(workspace,username));
            CREATE TABLE IF NOT EXISTS attempts(id INTEGER PRIMARY KEY CHECK(id=1), failures INTEGER NOT NULL, until INTEGER NOT NULL);''')
    @contextmanager
    def connect(self):
        db=sqlite3.connect(self.path,timeout=10);db.row_factory=sqlite3.Row;db.execute('PRAGMA foreign_keys=ON')
        try:
            with db:yield db
        finally:db.close()
    def workspace_path(self,workspace):return self.root/slug(workspace)/'trustai.sqlite3'
    def create(self,workspace,username,password,role):
        workspace,username=slug(workspace),slug(username)
        if role not in ROLES:raise ValueError('Invalid role.')
        salt=secrets.token_bytes(32);hashed=password_hash(password,salt)
        try:
            with self.connect() as db:db.execute('INSERT INTO users VALUES(?,?,?,?,?)',(workspace,username,role,salt.hex(),hashed))
        except sqlite3.IntegrityError:raise ValueError('User already exists.') from None
    def bootstrap(self):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT 1 FROM users LIMIT 1').fetchone():return None
            password=secrets.token_urlsafe(24);salt=secrets.token_bytes(32)
            db.execute('INSERT INTO users VALUES(?,?,?,?,?)',('default','admin','admin',salt.hex(),password_hash(password,salt)))
        return password
    def login(self,workspace,username,password):
        workspace,username=slug(workspace),slug(username)
        if not isinstance(password,str) or len(password)>256:raise ValueError('Invalid credentials.')
        now=int(time.time());session=None
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            attempt=db.execute('SELECT * FROM attempts WHERE id=1').fetchone()
            if attempt and attempt['failures']>=8 and attempt['until']>now:return None
            user=db.execute('SELECT * FROM users WHERE workspace=? AND username=?',(workspace,username)).fetchone()
            # Perform the same expensive operation even for an unknown user.
            supplied=hashlib.pbkdf2_hmac('sha256',password.encode(),bytes.fromhex(user['salt']) if user else b'\0'*32,ITERATIONS).hex()
            if not user or not hmac.compare_digest(supplied,user['password']):
                failures=attempt['failures']+1 if attempt and attempt['until']>now else 1
                db.execute('INSERT OR REPLACE INTO attempts VALUES(1,?,?)',(failures,now+60))
            else:
                db.execute('DELETE FROM attempts');db.execute('DELETE FROM sessions WHERE expires<=?',(now,))
                token=secrets.token_urlsafe(32);csrf=secrets.token_urlsafe(32)
                db.execute('INSERT INTO sessions VALUES(?,?,?,?,?)',(digest(token),workspace,username,csrf,now+SESSION_SECONDS))
                session=(token,{'workspace':workspace,'username':username,'role':user['role'],'token':csrf})
        return session
    def session(self,header):
        try:
            c=SimpleCookie();c.load(header or '');token=c['trustai_session'].value
        except (CookieError,KeyError):return None
        if not re.fullmatch(r'[A-Za-z0-9_-]{43}',token):return None
        with self.connect() as db:
            row=db.execute('SELECT s.workspace,s.username,s.csrf AS token,u.role FROM sessions s JOIN users u USING(workspace,username) WHERE s.id=? AND s.expires>?',(digest(token),int(time.time()))).fetchone()
        return dict(row) if row else None
    def logout(self,header):
        try:
            c=SimpleCookie();c.load(header or '');token=c['trustai_session'].value
        except (CookieError,KeyError):return
        with self.connect() as db:db.execute('DELETE FROM sessions WHERE id=?',(digest(token),))
    def users(self,workspace):
        with self.connect() as db:return [dict(r) for r in db.execute('SELECT username,role FROM users WHERE workspace=? ORDER BY username',(workspace,))]
    def change_password(self,user,old,new):
        salt=secrets.token_bytes(32);hashed=password_hash(new,salt)
        if not isinstance(old,str) or len(old)>256:raise ValueError('Invalid current password.')
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            row=db.execute('SELECT * FROM users WHERE workspace=? AND username=?',(user['workspace'],user['username'])).fetchone()
            supplied=hashlib.pbkdf2_hmac('sha256',old.encode(),bytes.fromhex(row['salt']),ITERATIONS).hex()
            if not hmac.compare_digest(supplied,row['password']):raise ValueError('Invalid current password.')
            db.execute('UPDATE users SET salt=?,password=? WHERE workspace=? AND username=?',(salt.hex(),hashed,user['workspace'],user['username']))
            db.execute('DELETE FROM sessions WHERE workspace=? AND username=?',(user['workspace'],user['username']))

def permitted(role,path):
    if role=='admin':return True
    if path in ('/api/logout','/api/password'):return True
    if path=='/api/scan':return role in ('engineer','security')
    if path in ('/api/applications','/api/versions','/api/assessments','/api/analytics'):return role=='engineer'
    if path=='/api/documents' or path.endswith('/review'):return role=='compliance'
    if path.startswith('/api/alerts/'):return role in ('security','compliance')
    if path in ('/api/intelligence','/api/judge'):return role in ('engineer','security','compliance')
    return False

def reset_password(identity,workspace,username,new):
    workspace,username=slug(workspace),slug(username);salt=secrets.token_bytes(32);hashed=password_hash(new,salt)
    with identity.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        if not db.execute('UPDATE users SET salt=?,password=? WHERE workspace=? AND username=?',(salt.hex(),hashed,workspace,username)).rowcount:raise ValueError('Account not found.')
        db.execute('DELETE FROM sessions WHERE workspace=? AND username=?',(workspace,username))
