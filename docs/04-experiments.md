# 04 — Evaluation and Experiments

## Required metrics

For classification, report precision, recall, F1-score, confusion matrix and false-positive rate. Accuracy can be reported but should not be the only metric, especially if the dataset is imbalanced. Also report training time, communication overhead and round-by-round metrics for federated learning.

## Experiments

| ID | Experiment | Comparison | Metrics |
|---|---|---|---|
| E1 | Centralized vs federated MLP | Same architecture and test protocol | Precision, recall, F1, false positives |
| E2 | Local vs global model | Independent tenant model and federated global model | Per-tenant F1 and recall |
| E3 | Federated rounds | Different number of rounds | Global and per-client metrics, training time |
| E4 | Tenant distributions | IID vs intentionally non-IID partitions | Per-tenant performance and convergence |
| E5 | Adaptive response | Monitoring only vs approved containment | Containment success and response latency |
| E6 | Correlation | Single-tenant events vs repeated sanitized patterns | True/false correlation leads in the lab |

## Fair evaluation rules

- Keep the final test set separate from all training clients.
- Use the same feature schema and preprocessing for all clients.
- Record class distribution for every tenant.
- Use repeatable random seeds where possible.
- Run more than one trial when time permits and report mean/variation.
- Do not claim that FL necessarily improves accuracy or that a correlation rule proves a real attack campaign.
