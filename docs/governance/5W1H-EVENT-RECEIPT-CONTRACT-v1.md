# 5W1H Event Receipt Contract v1

The cloud-sealing adapter records provider-boundary, seal, and verification operations. The receipt records what the adapter actually observed; it does not grant provider access.

Each event uses the shared schema at `schemas/5w1h-event-receipt-v1.schema.json`.

| Field | Meaning |
|---|---|
| who | Actor or accountable process |
| what | Exact provider-boundary operation |
| when_utc | UTC RFC 3339 timestamp |
| where | Provider, account scope, resource, or path |
| why | Purpose or triggering condition |
| how | Adapter and execution path |

Every receipt also records the task-bound authorization decision and scope, memory/network observability, changed files, result, and evidence references. Unknown observations remain explicit; they are never converted into a successful result.

A PASS requires evidence for the operation itself. A receipt does not grant cloud access or authorize network lockdown.
