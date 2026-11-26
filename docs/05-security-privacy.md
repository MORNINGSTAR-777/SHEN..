# 05 — Security, Privacy and Safety

## Lab boundary

Run all security activity only against workloads in your own isolated Kubernetes lab or systems for which you have explicit authorization. Do not run tests against college, public, cloud-provider or third-party systems without permission.

## Least privilege

- Use non-root tenant containers where feasible.
- Drop unnecessary Linux capabilities.
- Avoid privileged workloads except where the Falco sensor itself requires a narrowly scoped host integration.
- Restrict backend and policy-controller ServiceAccounts.
- Do not expose the event collector publicly.
- Keep secrets out of Git and use local environment files.

## Federated learning privacy

The design keeps raw tenant training data at the client and transmits model updates. That reduces raw-data centralization but does not guarantee privacy: gradients/parameters can leak information in some threat models. State this limitation accurately. Differential privacy and secure aggregation are optional future work, not implemented by this scaffold.

## Tenant separation

Namespaces are logical separation within one cluster. They are not equivalent to independent cloud accounts or independently administered clusters. Use RBAC, network policies, tenant-specific data paths and explicit labels, and describe the remaining shared-cluster trust boundary in the report.

## Network policy semantics

Kubernetes NetworkPolicies are additive. If another policy allows a flow, an additional deny-all NetworkPolicy does not necessarily override that allow. Build a coherent default-deny plus explicit-allow design, review all policies selecting the target pod, and test connectivity from both allowed and disallowed sources. Calico-specific global policies are an optional advanced approach and must be tested with the installed Calico version.

## High-risk actions

Keep isolation in approval mode. The policy controller should only apply pre-reviewed policy objects to allowlisted namespaces and workload labels. Log who approved the action, when it occurred and how to roll it back.
