# 02 — Component Specification and Data Contracts

## Infrastructure

- Create the cluster and tenant namespaces.
- Install Calico and verify a real deny/allow test before relying on NetworkPolicy.
- Apply least-privilege ServiceAccounts and RBAC.
- Deploy small, harmless workloads into all three namespaces.

## Falco and event forwarding

- Configure Falco rules for the controlled lab activities.
- Capture only fields needed for detection and research.
- Forward alerts through the selected event-forwarding component.
- Verify the actual JSON payload format before mapping fields in `monitoring/collector.py`.
- Do not assume every process execution is malicious; labels come from controlled test cases and a documented annotation process.

## Tenant resolution and data separation

Namespace mapping is explicit:

- `tenant-aws` -> `T001`
- `tenant-azure` -> `T002`
- `tenant-gcp` -> `T003`

Raw event files and training datasets are stored separately by tenant. The central dashboard database stores incident metadata, aggregate model metrics and response records—not the tenant training datasets.

## Feature contract

The first scaffold contains eight features:

1. `event_type_code`
2. `process_category_code`
3. `priority_code`
4. `privilege_indicator`
5. `network_indicator`
6. `event_frequency`
7. `hour_of_day`
8. `file_access_indicator`

The exact fields and coding are provisional. Validate them using real events from your lab. Version the schema and use the same feature mapping for all clients. Avoid including tenant identity as a predictive feature unless you have a research reason and explicitly evaluate the risk of tenant leakage.

## Dataset contract

Each tenant CSV must contain all feature columns plus `label`:

- `0` = normal
- `1` = suspicious

Use controlled and documented lab scenarios. Keep an untouched test set. Do not leak test records into local training or federated rounds. If datasets differ between tenants, report the distribution and compare IID and non-IID scenarios explicitly.

## Federated client contract

Each client must:

- Load only its own dataset.
- Use the identical MLP class and feature schema.
- Receive global model parameters.
- Perform local training.
- Return compatible model parameters and approved metrics.
- Never upload raw dataset rows to the coordinator.

Basic FL is not a formal privacy guarantee. Consider secure aggregation or differential privacy only as a later extension.

## Cross-tenant correlation contract

Use sanitized, allowlisted event metadata such as event category, normalized process category, a bounded time window and a non-sensitive signature. Avoid forwarding full command lines, credentials, file contents or raw logs. A correlation hit is a lead for investigation, not proof of a shared attacker.

## Database entities

- tenants
- alerts
- federated_rounds
- response_actions

Raw training data remains in tenant-local stores. The schema file under `database/` matches this bundle's selected database.
