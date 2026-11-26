# 07 — Setup and Deployment Runbook (UPDATED)

## Prerequisites

Recommended: 16 GB RAM minimum, modern 4-core CPU, and at least 50 GB free disk. 32 GB RAM is more comfortable for simultaneous Kubernetes, monitoring, federated clients and frontend development. Use Ubuntu Linux or a compatible Linux VM with supported kernel access.

## 1. Install and verify tools

Install Docker Engine, kubectl, Minikube, Helm, Python 3, Node.js and Git using their official instructions. Versions change; use supported current releases and record the exact versions in your final report.

## 2. Start Minikube

Example command for a Linux host:

```bash
minikube start --driver=docker --container-runtime=containerd --cni=calico --cpus=4 --memory=8192
kubectl get nodes
kubectl get pods -n kube-system
```

Increase resources only if your machine supports them. Verify Calico pods are healthy before continuing.

## 3. Create namespaces

```bash
kubectl apply -f infrastructure/minikube/namespaces/tenants.yaml
kubectl get namespaces
```

## 4. Build and load the sample workload

```bash
cd workloads/tenant-app
docker build -t project170-tenant-workload:local .
minikube image load project170-tenant-workload:local
cd ../..
```

The sample deployment manifest is an example for `tenant-aws`. Apply adapted copies to the other two tenant namespaces after changing labels and namespace.

```bash
kubectl apply -f infrastructure/workloads/tenant-aws.yaml
kubectl get pods -n tenant-aws
```

## 5. Deploy Falco

For this updated bundle, use the Falco Operator deployment path and the official Falco Operator guide. Then configure Falco event output to Falcosidekick and configure Falcosidekick to POST to the Python collector service. The exact Operator installation values and chart commands should be taken from the current official documentation for the version you install; do not copy an unverified chart command from an old tutorial.

Official documentation: https://falco.org/docs/setup/operator/

After deployment, verify the Falco pods and confirm that events reach the configured Falcosidekick output.

## 6. Run the Python collector locally for initial integration

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn monitoring.collector:app --host 127.0.0.1 --port 8091
```

Send a harmless test JSON event:

```bash
curl -X POST http://127.0.0.1:8091/falco \
  -H 'Content-Type: application/json' \
  -d '{"namespace":"tenant-aws","rule":"Project170 test event","priority":"Warning","output":"sample event","output_fields":{}}'
```

The collector scaffold writes JSONL files under `data/`. Verify the actual Falco/Falcosidekick payload shape and change the normalizer accordingly. Restrict the collector to localhost or the isolated cluster; this starter has no authentication.

## 7. Train a local MLP baseline

Prepare a tenant CSV containing the eight columns from `ml/features.py` plus `label` (0=normal, 1=suspicious). Then run:

```bash
python ml/train_local.py --csv data/tenant_aws/local_dataset.csv --output ml/checkpoints/tenant_a.pt
```

Do not train from the sample JSONL directly until you have validated the parsing, feature encoding and labels.

## 8. Federated learning

Follow `federated_learning/README.md` and the current official Flower PyTorch quickstart to create the Flower App. Connect its task/model functions to `ml/model.py` and load a distinct tenant dataset on each client. Do not transmit raw CSV records to the coordinator.

## 9. Backend and frontend

```bash
uvicorn backend.main:app --reload --port 8000
```

In a second terminal:

```bash
cd frontend/react-dashboard
npm install
npm run dev
```

The included UI contains placeholder values. Connect it to the implemented FastAPI routes before presenting live data.

## 10. Apply a policy only after manual validation

Review `infrastructure/networking/quarantine-example.yaml`. Label one disposable test pod, apply the policy in the test namespace, and verify ingress/egress from both permitted and denied peers. Review every other policy selecting that pod because Kubernetes policies are additive. Keep approval and rollback steps documented.

## Shutdown

```bash
minikube stop
```

For permanent cleanup after saving your results:

```bash
minikube delete
```
