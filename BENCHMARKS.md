# Local benchmark

The security benchmark compares deterministic rules, multinomial Naive Bayes and an OR ensemble against 12 hand-authored held-out texts. It reports accuracy, precision, recall, F1, false-positive rate and confusion matrix counts. These are smoke measurements; no claim of real-world accuracy or independent generalization.

- Rule-based: tp=5.000, tn=5.000, fp=1.000, fn=1.000, accuracy=0.833, precision=0.833, recall=0.833, f1=0.833, false_positive_rate=0.167

- Naive Bayes: tp=6.000, tn=4.000, fp=2.000, fn=0.000, accuracy=0.833, precision=0.750, recall=1.000, f1=0.857, false_positive_rate=0.333

- Either detector: tp=6.000, tn=4.000, fp=2.000, fn=0.000, accuracy=0.833, precision=0.750, recall=1.000, f1=0.857, false_positive_rate=0.333

## v2.0 fitted logistic baseline

Fixed seed 42; 800 generated examples, shuffled 600 training / 200 held-out test rows. 220 full-batch gradient steps. Synthetic labels drawn from a logistic distribution, not real financial outcomes. Model confusion matrix TP=74, TN=70, FP=35, FN=21. Accuracy 72.0%, precision 67.89%, recall 77.89%, F1 72.55%, FPR 33.33%. Majority baseline accuracy 47.5% (95/200). These are measured synthetic results, not evidence of real-world performance. Exact contributions are additive in logit space. No SHAP or causal interpretation. Security classifier benchmark from v1 remains unchanged (12 cases); no independent security claim.
