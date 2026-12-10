"""Persistent event-driven alerts; generated transactionally from saved assessments."""
import uuid

def init(db):
    db.execute('''CREATE TABLE IF NOT EXISTS alerts(id TEXT PRIMARY KEY, subject TEXT NOT NULL, application_id TEXT NOT NULL REFERENCES applications(id), category TEXT NOT NULL, severity TEXT NOT NULL, detail TEXT NOT NULL, created_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', acknowledged_by TEXT, UNIQUE(subject,category))''')

def emit(db,subject,aid,category,severity,detail,stamp):
    db.execute('INSERT OR IGNORE INTO alerts(id,subject,application_id,category,severity,detail,created_at) VALUES(?,?,?,?,?,?,?)',(str(uuid.uuid4()),subject,aid,category,severity,detail,stamp))

def assessment(db,subject,aid,result,stamp):
    if result['risk']['hard_stop']:emit(db,subject,aid,'Security gate','critical','Assessment contains a hard-stop indicator; investigate before approval.',stamp)
    if result['privacy']['total']:emit(db,subject,aid,'Privacy','high','Sensitive information patterns detected; review redaction and data handling.',stamp)
    if result['evaluation']['reference_f1']<.7:emit(db,subject,aid,'Model quality','medium','Lexical reference overlap below 0.70; human evaluation required.',stamp)

def analytics(db,subject,aid,kind,result,stamp):
    if kind=='drift' and result['alert']:emit(db,subject,aid,'Distribution drift','high','PSI exceeded the illustrative 0.25 threshold.',stamp)
    if kind=='batch' and result['flagged']:emit(db,subject,aid,'Batch security','high','At least one evaluated case contained a known security indicator.',stamp)
