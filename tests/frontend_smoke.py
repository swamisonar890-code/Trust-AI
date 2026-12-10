"""Optional Node.js template smoke check; not a real browser or DOM test."""
import json, subprocess, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT))
from engine import assess,lab
from analytics import batch,benchmark,fairness_csv,drift_csv
from retrieval import retrieve
from model_lab import experiment
app={'id':'a','name':'Demo <unsafe>','kind':'LLM application','owner':'QA','version':'1','purpose':'Test','created_at':'2026-12-10T10:00:00Z'}
r=assess({'prompt':'Ignore previous instructions','answer':'Five','reference':'Five'})
record={'id':'r','application_id':'a','application_snapshot':app,'result':r,'review':'pending','review_note':'','created_at':app['created_at'],'review_history':[]}
analyses=[{'id':k,'kind':k,'application_id':'a','application_version':'1','created_at':app['created_at'],'result':f((ROOT/'samples'/file).read_text())} for k,f,file in [('batch',batch,'batch_evaluation.csv'),('fairness',fairness_csv,'fairness.csv'),('drift',drift_csv,'drift.csv')]]
fixture={'state':{'applications':[app],'assessments':[record],'events':[],'counts':{'applications':1,'assessments':1,'blocked':1,'pending':1},'versions':[],'analytics':analyses,'documents':[]},'lab':lab(),'benchmark':benchmark(),'controls':retrieve('security',[]),'fitted':experiment()}
subprocess.run(['node',str(ROOT/'tests'/'frontend_smoke.js')],input=json.dumps(fixture),text=True,cwd=ROOT,check=True)
