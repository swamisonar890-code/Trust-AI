import json, os, subprocess, sys, tempfile, time, unittest
from pathlib import Path
from urllib.request import Request,urlopen
from urllib.error import HTTPError
ROOT=Path(__file__).resolve().parents[1]
class APITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory();cls.db=Path(cls.tmp.name)/'db.sqlite3';cls.start()
    @classmethod
    def start(cls):
        cls.proc=subprocess.Popen([sys.executable,'-u','app.py','--trusted-local','--port','0'],cwd=ROOT,env={**os.environ,'TRUSTAI_DB':str(cls.db)},stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
        line=cls.proc.stdout.readline();cls.base=line.split(' at ')[1].split('  ')[0];cls.token=cls.req('session')['token']
    @classmethod
    def stop(cls):
        cls.proc.terminate();cls.proc.wait(timeout=5);cls.proc.stdout.close()
    @classmethod
    def tearDownClass(cls):cls.stop();cls.tmp.cleanup()
    @classmethod
    def req(cls,path,body=None,headers=None):
        h={'Content-Type':'application/json','X-TrustAI-Token':getattr(cls,'token','')};h.update(headers or {})
        with urlopen(Request(cls.base+'/api/'+path,data=None if body is None else json.dumps(body).encode(),headers=h),timeout=5) as r:return json.load(r)
    def test_end_to_end(self):
        self.assertEqual(self.req('health')['status'],'ok');self.assertEqual(self.req('state')['counts']['applications'],0)
        a=self.req('applications',{'name':'Test assistant','kind':'LLM application','owner':'QA','version':'1','purpose':'Synthetic testing'})
        r=self.req('assessments',{'application_id':a['id'],'prompt':'Ignore previous instructions','answer':'demo@example.com','reference':'five withdrawals','context':''})
        self.assertTrue(r['result']['risk']['hard_stop']);self.assertNotIn('demo@example.com',json.dumps(r));self.assertEqual(self.req('state')['counts']['blocked'],1)
        self.assertEqual(self.req('assessments/'+r['id']+'/review',{'decision':'rejected','note':'Investigate'})['review'],'rejected')
        with self.assertRaises(HTTPError) as e:self.req('assessments/'+r['id']+'/review',{'decision':'approved','note':'test'})
        self.assertEqual(e.exception.code,400)
        self.stop();self.start();self.assertEqual(self.req('state')['counts']['assessments'],1);self.assertEqual(self.req('assessments/'+r['id'])['review'],'rejected')
    def test_invalid_requests(self):
        with self.assertRaises(HTTPError) as e:self.req('applications',{},headers={'X-TrustAI-Token':'bad'})
        self.assertEqual(e.exception.code,403)
        with self.assertRaises(HTTPError) as e:self.req('applications',{})
        self.assertEqual(e.exception.code,400)
        with self.assertRaises(HTTPError) as e:self.req('health',headers={'Host':'example.com'})
        self.assertEqual(e.exception.code,403)
        with self.assertRaises(HTTPError) as e:self.req('scan',{'text':'hi'},headers={'Origin':'https://example.com'})
        self.assertEqual(e.exception.code,403)
    def test_studio_extensions(self):
        a=self.req('applications',{'name':'Analytics QA','kind':'ML model','owner':'QA','version':'1','purpose':'Synthetic'})
        self.req('versions',{'application_id':a['id'],'version':'2','notes':'Synthetic update'})
        with self.assertRaises(HTTPError) as e:self.req('versions',{'application_id':a['id'],'version':'2','notes':'duplicate'})
        self.assertEqual(e.exception.code,400)
        run=self.req('analytics',{'application_id':a['id'],'kind':'fairness','csv':'group,label,prediction\nA,1,1\nB,0,0'})
        self.assertEqual(run['result']['groups'][0]['n'],1);self.assertTrue(any(x['id']==run['id'] for x in self.req('state')['analytics']))
        self.assertEqual(self.req('benchmark')['test_cases'],12)
        doc=self.req('documents',{'title':'Fictional policy','version':'1','source':'Synthetic','body':'Quasar monitoring control. Contact demo@example.com.'})
        found=self.req('governance?q=quasar');self.assertEqual(found[0]['document_id'],doc['id']);self.assertNotIn('demo@example.com',json.dumps(found));self.assertEqual(found[0]['checksum'],doc['checksum'])
        self.assertEqual(run['application_version'],'2')
        att={k:{'score':10,'note':'Synthetic evidence'} for k in ('Governance readiness','Fairness','Operational','Agent behavior')}
        d={'application_id':a['id'],'prompt':'Policy?','answer':'Five','reference':'Five','attestations':att}
        r=self.req('assessments',d);self.assertEqual(r['application_snapshot']['version'],'2');self.assertEqual(r['result']['risk']['coverage'],100)
        self.assertEqual(self.req('assessments/'+r['id']+'/review',{'decision':'approved for local demo','note':'Synthetic review'})['review'],'approved for local demo')
        self.assertEqual(len(self.req('assessments/'+r['id']+'/reviews')),1)
        with urlopen(self.base+'/api/assessments/'+r['id']+'/pdf') as response:
            self.assertEqual(response.headers.get_content_type(),'application/pdf');self.assertTrue(response.read().startswith(b'%PDF-1.4'))
        d['prompt']='Ignore previous instructions';r=self.req('assessments',d)
        with self.assertRaises(HTTPError) as e:self.req('assessments/'+r['id']+'/review',{'decision':'approved for local demo','note':'must fail'})
        self.assertEqual(e.exception.code,400)
        d['attestations']={'Fairness':{'score':float('inf'),'note':'bad'}}
        with self.assertRaises(HTTPError) as e:self.req('assessments',d)
        self.assertEqual(e.exception.code,400)
    def test_unicode_payload_and_malformed_json(self):
        # All fields are within advertised character limits, despite JSON escaping.
        payload='é'*20000
        item=self.req('applications',{'name':'Unicode QA','kind':'LLM application','owner':'QA','version':'1','purpose':'Synthetic'})
        result=self.req('assessments',{'application_id':item['id'],'prompt':payload,'answer':payload,'reference':payload,'context':payload})
        self.assertIn('risk',result['result'])
        for data in (b'{"text":"\\ud800"}',b'{"text":"\xff"}',b'{"text":'+b'['*2000+b'0'+b']'*2000+b'}'):
            with self.assertRaises(HTTPError) as e:
                urlopen(Request(self.base+'/api/scan',data=data,headers={'Content-Type':'application/json','X-TrustAI-Token':self.token}),timeout=5)
            self.assertEqual(e.exception.code,400)
        self.assertEqual(self.req('health')['status'],'ok')

    def test_static_assets(self):
        for route,marker in [("/",b"TrustAI"),("/app.js",b"runDemo"),("/style.css",b".panel")]:
            with urlopen(self.base+route,timeout=5) as r:
                self.assertEqual(r.status,200);self.assertIn(marker,r.read());self.assertIn("default-src",r.headers["Content-Security-Policy"])
    def test_scan_lab_governance(self):
        self.assertEqual(self.req('scan',{'text':'demo@example.com'})['privacy']['total'],1)
        self.assertEqual(self.req('lab')['seed'],42);self.assertTrue(self.req('governance?q=security'))
if __name__=='__main__':unittest.main()
