# 08 — Viva Notes and Demonstration Script

## One-line project statement

Project 170 monitors Kubernetes workload runtime behavior, classifies security events using a neural network, allows simulated tenants to collaboratively improve model parameters through federated learning without centralizing raw training datasets, correlates sanitized cross-tenant patterns and recommends risk-based network containment.

## Viva questions

**Why Kubernetes?** It provides a reproducible cloud-native environment for containerized tenant workloads.

**Why simulate multiple clouds?** It lets the project test tenant separation and collaboration locally without paying for or operating three cloud providers. The simulation is not equivalent to three independent clouds.

**Why Falco?** It observes runtime system activity and emits events matching configured security rules.

**Why PyTorch MLP?** Security events can be represented as structured feature vectors; a small MLP is a manageable neural classifier.

**Why Flower?** It coordinates local client training and parameter aggregation.

**Why FedAvg?** It is a straightforward baseline for averaging compatible model updates.

**Does federated learning guarantee privacy?** No. It avoids sending raw training rows in this workflow, but model updates can still leak information. Stronger privacy requires additional methods.

**Why cross-tenant correlation?** A global classifier and a metadata correlation engine solve different tasks. Correlation looks for related sanitized patterns across tenant contexts.

**Why NetworkPolicy?** It enables network-level restriction of selected workloads. It does not stop a process or clean a container.

## Demonstration order

1. Show the three namespaces and workloads.
2. Show Falco monitoring.
3. Generate a controlled, harmless lab event.
4. Show the event reaching the tenant-specific collector path.
5. Show the feature vector and MLP prediction.
6. Run a federated round with three clients and show that raw datasets stay client-side.
7. Show global-model metrics and a cross-tenant correlation example.
8. Display the risk score and recommended action.
9. Approve a quarantine policy for a disposable test workload.
10. Verify network restriction and show the dashboard history.
