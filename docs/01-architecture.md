# 01 — Technical Architecture (UPDATED)

## 1. Scope and assumptions

Project 170 monitors containerized workloads in three logically separated simulated tenants. Falco generates runtime security events. A Python collector resolves tenant identity and prepares a consistent event representation. Each tenant trains a PyTorch MLP locally. Flower coordinates federated rounds and aggregates model parameters with FedAvg. A global model supports subsequent tenant inference. A separate correlation engine identifies repeated sanitized patterns across tenants. A transparent risk engine recommends proportionate response. An administrator approves high-risk enforcement.

The project is local-only. There is one Minikube cluster and one namespace per simulated provider profile.

## 2. Tenant mapping

| Simulated provider | Namespace | Tenant ID |
|---|---|---|
| AWS profile | `tenant-aws` | `T001` |
| Azure profile | `tenant-azure` | `T002` |
| GCP profile | `tenant-gcp` | `T003` |

A `security-system` namespace contains shared infrastructure such as the event collector and backend where appropriate. For the research demonstration, tenant datasets remain logically separated in distinct tenant-local directories or volumes.

## 3. Two connected workflows

### A. Runtime detection workflow

1. A tenant workload performs normal or controlled suspicious lab activity.
2. Falco detects activity matching configured rules.
3. The event-forwarding component sends a JSON alert to the Python collector.
4. The collector normalizes the payload and resolves the Kubernetes namespace to a tenant ID.
5. Tenant-specific preprocessing converts the event to the fixed feature schema.
6. The currently distributed MLP predicts normal or suspicious behavior.
7. A separate correlation engine checks sanitized signatures for related activity in other tenants.
8. The risk engine calculates a 0–100 score.
9. The policy engine records a recommendation. A privileged administrator approves high-risk isolation.
10. The dashboard displays the incident and response history.

### B. Federated training workflow

1. The coordinator initializes a common MLP architecture and parameter set.
2. Each client receives the same initial global parameters.
3. Each client trains locally on its own tenant dataset.
4. Clients send model parameters and limited training metrics—not raw training rows—to Flower.
5. FedAvg aggregates compatible model parameters.
6. The coordinator distributes the updated global parameters.
7. The updated model is used for later local inference and the next training round.

Federated training is periodic/batch-oriented; it should not run once for every individual event.

## 4. Component diagram

```mermaid
flowchart TB
  subgraph K8S[Single Minikube cluster]
    subgraph A[tenant-aws]
      WA[Workload A]
      DA[Tenant A local dataset]
      CA[ML client A]
    end
    subgraph B[tenant-azure]
      WB[Workload B]
      DB[Tenant B local dataset]
      CB[ML client B]
    end
    subgraph C[tenant-gcp]
      WC[Workload C]
      DC[Tenant C local dataset]
      CC[ML client C]
    end
    F[Falco sensors]
    E[Event forwarding + Python collector]
    FL[Flower coordinator]
    R[Risk + policy engine]
    API[FastAPI]
  end
  WA --> F
  WB --> F
  WC --> F
  F --> E
  E --> DA
  E --> DB
  E --> DC
  DA --> CA
  DB --> CB
  DC --> CC
  CA --> FL
  CB --> FL
  CC --> FL
  FL --> CA
  FL --> CB
  FL --> CC
  CA --> R
  CB --> R
  CC --> R
  R --> API
  E --> API
  FL --> API
  API --> UI[React dashboard]
```

## 5. Deployment profile

- Linux environment: Ubuntu or a compatible Linux VM with supported kernel access.
- Container image build: Docker builds images; Minikube uses containerd as its Kubernetes runtime.
- Kubernetes: Minikube.
- CNI: Calico, because the project needs enforced NetworkPolicy experiments.
- Namespaces: three tenants plus security-system (and falco if using a separate namespace).
- Runtime monitoring: Falco Operator + Falcosidekick.
- Backend/database: FastAPI + PostgreSQL.
- Dashboard: React + TypeScript + Vite + Recharts.

## 6. MLP design

Use a small fully connected MLP for structured event features:

- Input: 8 initial features (versioned schema in `ml/features.py`).
- Hidden layer 1: 64 units, ReLU.
- Dropout: 0.2.
- Hidden layer 2: 32 units, ReLU.
- Output: 2 logits (normal, suspicious).
- Loss: CrossEntropyLoss.
- Optimizer: Adam, initial learning rate 0.001.

These are starting hyperparameters, not claimed optimal values. Tune and report measured results. All tenant clients must use the same feature order, categorical mapping, normalization rules and model definition.

## 7. Risk model

`Risk = 0.5 × M + 0.3 × S + 0.2 × C`

- M: suspicious-class model confidence on a 0–100 scale.
- S: event severity score on a 0–100 scale.
- C: contextual risk score on a 0–100 scale.

Suggested project thresholds: 0–30 low, 31–70 medium, 71–100 high. These are project-defined thresholds and must be evaluated.

## 8. Response design

- Low: record and monitor.
- Medium: recommend a narrowly scoped communication restriction.
- High: request approval, then apply a pre-tested quarantine NetworkPolicy.

Kubernetes NetworkPolicies are additive. Existing allow policies can still permit traffic, so review the complete policy set and verify actual connectivity. NetworkPolicy provides network containment, not process termination or malware cleanup.
