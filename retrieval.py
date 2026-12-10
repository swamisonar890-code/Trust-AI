"""Versioned local policy retrieval; lexical TF-IDF, no generative model."""
import math
import re
from collections import Counter
from engine import CONTROLS, privacy

def terms(text):return Counter(re.findall(r'[a-z0-9]{2,}',text.lower()))
def chunks(text, size=120, overlap=20):
    words=text.split();return [' '.join(words[i:i+size]) for i in range(0,len(words),size-overlap)]
def retrieve(query, docs, limit=6, include_zero=False):
    q=terms(query)
    records=[{**c,'review_status':'Human verification required','provenance':'Curated public reference'} for c in CONTROLS]
    for doc in docs:
        for i,text in enumerate(chunks(doc['body']),1):
            records.append({'id':doc['id']+f':{i}','title':doc['title']+f' · {i}','text':text,'source':doc['source']+' · version '+doc['version'],'url':None,'tags':doc['title'],'review_status':'User-provided, unverified','provenance':'Local policy text','document_id':doc['id'],'version':doc['version'],'checksum':doc['checksum']})
    vectors=[terms(' '.join([r['title'],r['text'],r.get('tags','')])) for r in records]
    df=Counter(t for v in vectors for t in v);n=len(vectors)
    idf=lambda t:math.log(1+n/(1+df[t]))
    def vector(v):return {t:(1+math.log(c))*idf(t) for t,c in v.items()}
    qv=vector(q);qn=math.sqrt(sum(x*x for x in qv.values()))
    result=[]
    for r,v in zip(records,vectors):
        vv=vector(v);vn=math.sqrt(sum(x*x for x in vv.values()));score=sum(qv[t]*vv.get(t,0) for t in qv)/(qn*vn) if qn and vn else 0
        if score or include_zero:result.append({**r,'retrieval_score':round(score,4),'matches':len(q.keys()&v.keys())})
    return sorted(result,key=lambda r:-r['retrieval_score'])[:limit]
