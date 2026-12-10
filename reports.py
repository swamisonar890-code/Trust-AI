"""Small, dependency-free PDF report writer (PDF 1.4, Helvetica)."""
import textwrap

def pdf_report(record):
    a=record['application_snapshot'];r=record['result'];risk=r['risk']
    lines=['TRUSTAI / GOVERNANCE ASSESSMENT','Local workspace | Evidence-backed assessment','',f"Application: {a['name']} | Version: {a['version']}",f"Assessment ID: {record['id']}",f"Created: {record['created_at']}",f"Owner: {a['owner']}",'', 'EXECUTIVE SUMMARY',f"Risk bounds: {risk['lower']} - {risk['upper']} / 100",f"Evidence coverage: {risk['coverage']}% | Hard stop: {risk['hard_stop']}",f"Status: {risk['status']}",f"Review: {record['review']} | {record['review_note']}",'','RISK DIMENSIONS']
    lines += [f"{k}: {v if v is not None else 'Not measured'} (weight {risk['weights'][k]}%)" for k,v in risk['dimensions'].items()]
    lines += ['', 'REVIEW HISTORY']+[f"{x['created_at']}: {x['decision']} | {x['note']}" for x in record.get('review_history',[])]
    lines += ['', 'MANUAL ATTESTATIONS']+[f"{k}: {v['score']} | {v['note']} | {v['source']}" for k,v in risk.get('attestations',{}).items()]
    lines += ['', 'EVALUATION METRICS']+[f'{k}: {v}' for k,v in r['evaluation'].items()]+['','SECURITY AND PRIVACY',f"Rule indicators: {', '.join(r['security']['findings']) or 'None detected'}",f"Sensitive pattern counts: {r['privacy']['counts']}", '', 'GOVERNANCE REFERENCES']
    for c in r['controls']:
        lines += [c['title'],c['text'],f"Reference: {c['id']} | {c['source']}",f"Review status: {c.get('review_status','Human verification required')}"]
        if c.get('url'):lines.append(c['url'])
        if c.get('document_id'):lines += [f"Document: {c['document_id']} | Version: {c['version']}",f"SHA-256: {c['checksum']}"]
    lines += ['', 'INITIAL WORKFLOW TRACE']+[f"{x['step']} | {x['status']}: {x['detail']}" for x in r['workflow']]
    if r['security'].get('classifier'):lines += ['', 'ADVISORY ML CLASSIFIER',str(r['security']['classifier'])]
    lines += ['', 'RECOMMENDATIONS']+r['recommendations']+['','LIMITATIONS']+r['limitations']
    wrapped=[part for line in lines for part in (textwrap.wrap(str(line),51,break_long_words=True,break_on_hyphens=False,replace_whitespace=True) or [''])]
    pages=[wrapped[i:i+42] for i in range(0,len(wrapped),42)]
    objs=[b'<< /Type /Catalog /Pages 2 0 R >>',b'',b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>'];kids=[]
    def literal(s):return s.encode('cp1252','replace').replace(b'\\',b'\\\\').replace(b'(',b'\\(').replace(b')',b'\\)')
    for i,page in enumerate(pages,1):
        pid=len(objs)+1;cid=pid+1;kids.append(f'{pid} 0 R');objs.append(f'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents {cid} 0 R >>'.encode());stream=b'0.08 0.17 0.29 rg 0 790 595 52 re f\nBT /F1 16 Tf 1 1 1 rg 40 810 Td (TrustAI | Assessment report) Tj ET\nBT /F1 10 Tf 0.13 0.19 0.27 rg 40 762 Td 16 TL\n'+b'\n'.join(b'('+literal(line)+b') Tj T*' for line in page)+b'\nET\nBT /F1 9 Tf 0.3 0.4 0.5 rg 40 34 Td ('+f'Local report | Page {i} of {len(pages)}'.encode()+b') Tj ET';objs.append(f'<< /Length {len(stream)} >>\nstream\n'.encode()+stream+b'\nendstream')
    objs[1]=f'<< /Type /Pages /Count {len(pages)} /Kids [{" ".join(kids)}] >>'.encode();out=bytearray(b'%PDF-1.4\n%\xe2\xe3\xcf\xd3\n');offsets=[0]
    for i,obj in enumerate(objs,1):offsets.append(len(out));out.extend(f'{i} 0 obj\n'.encode()+obj+b'\nendobj\n')
    start=len(out);out.extend(f'xref\n0 {len(offsets)}\n0000000000 65535 f \n'.encode());out.extend(b''.join(f'{o:010d} 00000 n \n'.encode() for o in offsets[1:]));out.extend(f'trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n'.encode());return bytes(out)
