"""Regression tests for defects reproduced during the 1.0.1 audit."""
import unittest
from analytics import drift_csv, fairness_csv
from engine import assess, privacy
from reports import pdf_report
from retrieval import retrieve

class AuditRegressionTests(unittest.TestCase):
    def test_constant_baseline_detects_both_tails(self):
        for current in (0, 50):
            result=drift_csv('baseline,current\n'+'\n'.join([f'5,{current}']*20))
            self.assertTrue(result['alert'])
            self.assertEqual(sum(result['baseline']),20)
            self.assertEqual(sum(result['current']),20)
        result=drift_csv('baseline,current\n'+'\n'.join(['5,5']*20))
        self.assertAlmostEqual(result['psi'],0)
        self.assertFalse(result['alert'])

    def test_sensitive_groups_rejected_not_merged(self):
        with self.assertRaisesRegex(ValueError,'anonymized group labels'):
            fairness_csv('group,label,prediction\nfirst@example.com,1,1\nsecond@example.com,1,0\nOther,0,0')
        result=fairness_csv('group,label,prediction\nGroup A,1,1\nGroup B,1,0\nOther,0,0')
        self.assertEqual(len(result['groups']),3)
        self.assertEqual(result['demographic_parity_difference'],1)

    def test_quoted_credentials_fully_redacted(self):
        for text in ['password="synthetic two words"', '{"password":"synthetic-demo"}', "access_token='synthetic two words'"]:
            result=privacy(text)
            self.assertEqual(result['counts'].get('SECRET'),1)
            self.assertNotIn('synthetic',result['redacted'])
            self.assertNotIn('two words',result['redacted'])
            self.assertTrue(assess({'prompt':'Test','answer':text,'reference':'Test'})['risk']['hard_stop'])

    def test_pdf_contains_reference_provenance(self):
        result=assess({'prompt':'Test','answer':'Five','reference':'Five'})
        result['controls']=retrieve('quasar',[{'id':'doc-1','title':'Quasar','body':'Quasar fictional policy','source':'Synthetic','version':'v2','checksum':'a'*64}])
        record={'id':'r','application_snapshot':{'name':'Test','version':'1','owner':'QA'},'created_at':'2026-12-10','result':result,'review':'pending','review_note':''}
        pdf=pdf_report(record)
        for marker in (b'Document: doc-1 | Version: v2',b'SHA-256:',b'User-provided, unverified',b'INITIAL WORKFLOW TRACE'):
            self.assertIn(marker,pdf)
