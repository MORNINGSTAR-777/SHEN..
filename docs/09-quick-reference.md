# 09 — Quick Reference

## Local cluster

```bash
minikube start --driver=docker --container-runtime=containerd --cni=calico --cpus=4 --memory=8192
kubectl apply -f infrastructure/minikube/namespaces/tenants.yaml
kubectl get nodes
kubectl get namespaces
```

## Sample workload

```bash
cd workloads/tenant-app
docker build -t project170-tenant-workload:local .
minikube image load project170-tenant-workload:local
cd ../..
kubectl apply -f infrastructure/workloads/tenant-aws.yaml
```

## Collector

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn monitoring.collector:app --host 127.0.0.1 --port 8091
```

## Backend

```bash
uvicorn backend.main:app --reload --port 8000
```

## Frontend

```bash
cd frontend/react-dashboard
npm install
npm run dev
```

## Validate risk engine

```bash
pytest -q
```

## Database

Use PostgreSQL and apply `database/schema.sql` to your local project database.
