# 03 — Implementation Plan (12 Weeks)

| Week | Work | Exit criterion |
|---|---|---|
| 1 | Ubuntu/Linux, Docker, kubectl, Minikube | Linux environment and cluster run |
| 2 | Calico, namespaces, RBAC, sample workloads | Three namespaces and verified network policy test |
| 3 | Falco deployment and controlled test events | Falco emits expected lab events |
| 4 | Event forwarding, collector, tenant resolver | JSON events reach the correct tenant store |
| 5 | Dataset labeling and feature schema | Three documented tenant datasets |
| 6 | PyTorch MLP baseline | Local model trains and produces metrics |
| 7 | Backend and database | API stores and serves approved metadata |
| 8 | Flower client/server integration | Three clients complete one federated round |
| 9 | FedAvg evaluation | Multiple rounds and centralized-vs-federated comparison |
| 10 | Cross-tenant correlation and risk engine | Correlation alerts and reproducible risk scores |
| 11 | Approval workflow, NetworkPolicy, dashboard | Tested manual approval and visible incident flow |
| 12 | Integration, tests, report and demo | Clean reproducible end-to-end demonstration |

## Build vertically

Do not start by implementing every module in parallel. First make one controlled runtime event reach the collector. Then make a local MLP classify a labeled record. Then add Flower. Then add risk and response. Build the dashboard around stable APIs, not mock data alone.

## Definition of done

- Minikube and Calico work.
- Three tenant namespaces contain workloads.
- Falco captures controlled events.
- The collector identifies tenant identity correctly.
- Tenant training data is separate.
- MLP trains and is evaluated with precision, recall, F1 and confusion matrix.
- Three Flower clients complete federated rounds.
- Centralized and federated results are compared fairly.
- Cross-tenant correlation produces explainable alerts.
- Risk score is transparent and tested.
- Policy approval and quarantine behavior are verified in the isolated lab.
- Dashboard shows tenants, events, alerts, model metrics and response history.
