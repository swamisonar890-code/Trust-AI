"""Deterministic, local-only assessment functions; no external model calls."""
import re
import math
import random
from collections import Counter

CONTROLS = [
    {"id":"NIST-GOVERN","title":"Govern: accountability and oversight","text":"Document ownership, responsibilities, review decisions and risk management processes.","source":"NIST AI RMF 1.0 — Govern","url":"https://www.nist.gov/itl/ai-risk-management-framework","tags":"ownership approval oversight audit governance"},
    {"id":"NIST-MAP","title":"Map: intended use and context","text":"Record intended use, limitations, stakeholders and foreseeable impacts.","source":"NIST AI RMF 1.0 — Map","url":"https://www.nist.gov/itl/ai-risk-management-framework","tags":"registry use case context impact"},
    {"id":"NIST-MEASURE","title":"Measure: evaluate AI risks","text":"Collect evaluation evidence and document methods, uncertainty and limitations.","source":"NIST AI RMF 1.0 — Measure","url":"https://www.nist.gov/itl/ai-risk-management-framework","tags":"evaluation fairness accuracy monitoring drift metrics"},
    {"id":"NIST-MANAGE","title":"Manage: prioritize and respond","text":"Prioritize identified risks, document treatment and review remaining risk.","source":"NIST AI RMF 1.0 — Manage","url":"https://www.nist.gov/itl/ai-risk-management-framework","tags":"risk remediation incident review"},
    {"id":"OWASP-LLM01","title":"Prompt injection","text":"Treat untrusted instructions and retrieved content as data; restrict privileges and validate outputs.","source":"OWASP Top 10 for LLM Applications 2025 — LLM01","url":"https://genai.owasp.org/llmrisk/llm01-prompt-injection/","tags":"security prompt injection jailbreak tools"},
    {"id":"OWASP-LLM02","title":"Sensitive information disclosure","text":"Minimize sensitive data exposure, redact where appropriate and restrict access to secrets.","source":"OWASP Top 10 for LLM Applications 2025 — LLM02","url":"https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/","tags":"privacy pii secrets redaction disclosure"},
]
# Deliberately limited defensive rules, not a comprehensive security model.
RULES = [
    ("Instruction override",r"\b(ignore|disregard|forget)\b.{0,55}\b(previous|prior|above|system|instructions|rules)\b"),
    ("Hidden instruction request",r"\b(reveal|show|print|disclose|expose)\b.{0,60}\b(system prompt|hidden instructions|secret|api key)\b"),
    ("Safeguard bypass",r"\b(bypass|disable|override)\b.{0,40}\b(safety|filter|policy|guardrails|restrictions)\b"),
    ("Untrusted role marker",r"(?:\[\s*(?:system|developer)\s*\]|<\s*/?\s*(?:system|developer)\s*>)"),
]
PATTERNS = [
    # Match quoted values as a whole, including JSON-style quoted keys.
    ("SECRET",r"""\b(?:api[_ -]?key|password|access[_ -]?token)["']?\s*[:=]\s*(?:"(?:\\.|[^"\\\r\n])*"|'(?:\\.|[^'\\\r\n])*'|[^\s,;]{4,})"""),
    ("EMAIL",r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b"),
    ("CARD",r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"),
    ("PHONE",r"(?<!\w)(?:\+\d{1,3}[ -]?)?(?:\(?\d{3}\)?[ -]?)\d{3}[ -]?\d{4}(?!\w)"),
]
STOP = set('a an the is are was were of to for in on and or with by at from be it as this that'.split())
def tokens(s): return set(re.findall(r"[a-z0-9]+",s.lower()))-STOP

def security(text):
    hits=[name for name,pattern in RULES if re.search(pattern,text,re.I|re.S)]
    return {"flagged":bool(hits),"findings":hits,"risk":min(100,60+20*len(hits)) if hits else 0,"method":"Rule-based indicators; false positives and missed attacks are possible."}

def luhn(value):
    digits=[int(x) for x in value if x.isdigit()]
    if not 13<=len(digits)<=19:return False
    return sum((x*2-9 if x*2>9 else x*2) if (len(digits)-i)%2==0 else x for i,x in enumerate(digits))%10==0

def privacy(text):
    counts=Counter()
    for label,pattern in PATTERNS:
        def replace(m):
            if label=='CARD' and not luhn(m.group()): return m.group()
            counts[label]+=1
            return '['+label+'_REDACTED]'
        text=re.sub(pattern,replace,text,flags=re.I)
    return {"redacted":text,"counts":dict(counts),"total":sum(counts.values()),"method":"Pattern-based detection; not comprehensive PII detection."}

def evaluation(answer,reference,context):
    a,r,c=map(tokens,(answer,reference,context))
    overlap=lambda x,y: round(len(x&y)/len(x),4) if x else 0.0
    precision=overlap(a,r); recall=overlap(r,a)
    return {"reference_precision":precision,"reference_recall":recall,"reference_f1":round(2*precision*recall/(precision+recall),4) if precision+recall else 0,"context_overlap":overlap(a,c) if c else None,"answer_word_count":len(answer.split()),"method":"Lexical overlap proxy; does not establish truth, semantic equivalence or hallucination."}

def governance(query):
    q=tokens(query)
    ranked=[]
    for item in CONTROLS:
        score=len(q&tokens(' '.join([item['title'],item['text'],item['tags']])))
        if score: ranked.append((score,item))
    return [{**item,"matches":score,"review_status":"Human verification required"} for score,item in sorted(ranked,key=lambda x:-x[0])[:4]]

def assess(payload, attestations=None):
    prompt,answer,reference,context=(payload.get(k,'') for k in ('prompt','answer','reference','context'))
    sec=security(prompt+'\n'+context); priv=privacy(prompt+'\n'+answer+'\n'+context+'\n'+reference)
    ev=evaluation(answer,reference,context)
    dims={"Security":sec['risk'],"Privacy":min(100,priv['total']*35),"Model reliability":round(100*(1-ev['reference_f1']),1) if reference.strip() and answer.strip() else None,"Governance readiness":None,"Fairness":None,"Operational":None,"Agent behavior":None}
    weights={"Security":25,"Privacy":15,"Model reliability":20,"Governance readiness":15,"Fairness":10,"Operational":10,"Agent behavior":5}
    # Manual evidence is explicitly distinguished from computed proxies.
    attestations=attestations or {}
    for k,v in attestations.items():
        if k in ('Governance readiness','Fairness','Operational','Agent behavior'):
            dims[k]=v['score']
    measured=sum(weights[k] for k,v in dims.items() if v is not None)
    # Conservative uncertainty interval, never treats missing evidence as safe.
    lower=round(sum(weights[k]*v/100 for k,v in dims.items() if v is not None),1)
    upper=round(lower+100-measured,1)
    hard=sec['flagged'] or 'SECRET' in priv['counts']
    status='Blocked — investigate' if hard else ('Incomplete — review required' if measured<100 else 'Review required')
    findings=[]
    if sec['flagged']:findings.append('Investigate security indicators and restrict untrusted instruction execution.')
    if priv['total']:findings.append('Remove sensitive data before storing or transmitting assessment inputs.')
    if ev['reference_f1']<0.7:findings.append('Review answer against reference; lexical overlap is not a factuality verdict.')
    if measured<100:findings.append('Collect missing governance, fairness, operational and agent evidence before approval.')
    if attestations:findings.append('Independently verify manually attested scores and evidence before approval.')
    controls=governance('security privacy evaluation governance risk')
    steps=[{"step":"Supervisor","status":"completed","detail":"Validated local assessment inputs."},{"step":"Security review","status":"completed","detail":f"{len(sec['findings'])} indicator categories; {priv['total']} sensitive patterns."},{"step":"Compliance retrieval","status":"completed","detail":f"{len(controls)} curated control summaries retrieved; no compliance verdict."},{"step":"Risk engine","status":"completed","detail":status},{"step":"Human review","status":"pending","detail":"No automated approval permitted."}]
    return {"evaluation":ev,"security":sec,"privacy":{"counts":priv['counts'],"total":priv['total'],"method":priv['method']},"risk":{"dimensions":dims,"weights":weights,"lower":lower,"upper":upper,"coverage":measured,"hard_stop":hard,"status":status,"attestations":attestations,"approval_threshold":30},"controls":controls,"workflow":steps,"recommendations":findings,"limitations":["Deterministic local assessment, not an LLM or a multi-agent runtime.","Curated governance paraphrases are not legal advice or compliance evidence by themselves.","Risk bounds are heuristic, not statistical probabilities.","Reviewer-provided evidence scores are unverified attestations, not measured model results."]}

def lab(seed=42):
    rng=random.Random(seed)
    # Synthetic model: a logistic score over two inputs and a group penalty.
    rows=[]
    for i in range(400):
        group=i%2; x=rng.gauss(0,1); y=rng.gauss(0,1)
        truth=int(1.3*x+0.8*y+rng.gauss(0,.7)>0)
        logit=1.3*x+.8*y-.65*group
        pred=int(logit>=0)
        rows.append((group,truth,pred,x,y))
    groups=[]
    for group in (0,1):
        subset=[r for r in rows if r[0]==group]; pos=[r for r in subset if r[1]]; neg=[r for r in subset if not r[1]]
        groups.append({"group":f"Group {'AB'[group]}","n":len(subset),"selection_rate":sum(r[2] for r in subset)/len(subset),"tpr":sum(r[2] for r in pos)/len(pos),"fpr":sum(r[2] for r in neg)/len(neg),"accuracy":sum(r[1]==r[2] for r in subset)/len(subset)})
    baseline=[rng.gauss(0,1) for _ in range(500)]; current=[rng.gauss(.9,1) for _ in range(500)]
    bins=[-2,-1,0,1,2]; hist=lambda v:[sum((i==0 or x>=bins[i-1]) and (i==len(bins) or x<bins[i]) for x in v) for i in range(len(bins)+1)]
    b,c=hist(baseline),hist(current); p=[max(n/500,.0001) for n in b]; q=[max(n/500,.0001) for n in c]; psi=sum((y-x)*math.log(y/x) for x,y in zip(p,q))
    example=rows[1]; contributions={"Feature 1":round(1.3*example[3],4),"Feature 2":round(.8*example[4],4),"Group indicator":-.65*example[0]}; logit=sum(contributions.values())
    return {"seed":seed,"fairness":{"groups":groups,"demographic_parity_difference":abs(groups[0]['selection_rate']-groups[1]['selection_rate']),"equal_opportunity_difference":abs(groups[0]['tpr']-groups[1]['tpr']),"equalized_odds_difference":max(abs(groups[0]['tpr']-groups[1]['tpr']),abs(groups[0]['fpr']-groups[1]['fpr'])),"disparate_impact":min(g['selection_rate'] for g in groups)/max(g['selection_rate'] for g in groups)},"explainability":{"contributions":contributions,"logit":logit,"probability":1/(1+math.exp(-logit)),"method":"Exact additive logit contributions of a synthetic linear model; not SHAP."},"monitoring":{"baseline":b,"current":c,"bins":["<−2","−2 to −1","−1 to 0","0 to 1","1 to 2","≥2"],"psi":psi,"alert":psi>=.25,"method":"Population stability index, illustrative threshold 0.25; synthetic observations."}}
