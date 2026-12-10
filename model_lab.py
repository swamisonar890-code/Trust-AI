"""CPU-only fitted logistic baseline, held-out metrics and exact logit attributions."""
import math, random
from analytics import metrics

def sigmoid(x):return 1/(1+math.exp(-max(-60,min(60,x))))

def experiment(seed=42):
    rng=random.Random(seed); rows=[]
    for i in range(800):
        a,b=rng.gauss(0,1),rng.gauss(0,1);g=rng.randrange(2)
        label=int(rng.random()<sigmoid(1.4*a-.8*b+.35*g))
        rows.append(([a,b,g],label))
    rng.shuffle(rows);train,test=rows[:600],rows[600:];w=[0.,0.,0.];bias=0.
    for _ in range(220):
        grad=[0.,0.,0.];gb=0.
        for x,y in train:
            error=sigmoid(bias+sum(a*b for a,b in zip(w,x)))-y;gb+=error
            for j in range(3):grad[j]+=error*x[j]
        bias-=.3*gb/len(train)
        for j in range(3):w[j]-=.3*grad[j]/len(train)
    pred=[int(sigmoid(bias+sum(a*b for a,b in zip(w,x)))>=.5) for x,y in test]
    x,y=test[0];contributions=[a*b for a,b in zip(w,x)];logit=bias+sum(contributions)
    return {'seed':seed,'train_cases':len(train),'test_cases':len(test),'metrics':metrics([y for x,y in test],pred),'majority_baseline':metrics([y for x,y in test],[int(sum(y for x,y in train)>=len(train)/2)]*len(test)),'features':[{'name':name,'coefficient':v,'value':value,'contribution':c} for name,v,value,c in zip(['Feature A','Feature B','Group indicator'],w,x,contributions)],'intercept':bias,'logit':logit,'probability':sigmoid(logit),'label':y,'method':'Fitted logistic regression on synthetic data, fixed held-out split; exact additive logit contributions, not SHAP or causal explanations.'}
