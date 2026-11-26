# 06 — Technology Decisions (UPDATED)

| Layer | Selection | Reason |
|---|---|---|
| OS | Ubuntu Linux | Reliable Linux kernel access for runtime monitoring |
| Image build | Docker | Reproducible container images |
| Kubernetes | Minikube | Local single-cluster development |
| CNI | Calico | Enforces NetworkPolicy |
| Runtime monitoring | Falco Operator + Falcosidekick | Runtime event visibility and forwarding |
| ML | PyTorch MLP | Neural classification of structured event features |
| Federated learning | Flower + FedAvg | Multi-client parameter aggregation |
| Event processing | Python + Pandas | Normalize and transform security events |
| Backend | FastAPI | REST API and service integration |
| Database | PostgreSQL | Store alert and system metadata |
| Frontend | React + TypeScript + Vite + Recharts | Security dashboard |
| Policy | Kubernetes NetworkPolicy | Network-level containment |

## Main tradeoff

This local-only architecture is cost-conscious and reproducible, but the three simulated tenants share one Kubernetes cluster and host. It demonstrates tenant-aware data separation and federated workflows; it does not prove isolation or performance characteristics of three independent cloud providers.
