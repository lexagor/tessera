# Multi-region and high availability

Tessera's broker is stateless when it uses shared Postgres and Redis. That makes a multi-replica,
multi-region deployment a matter of shared state, signing keys, and evidence replication rather
than a different application architecture.

## Topology

```
                 Global DNS / load balancer (health: /healthz)
                    │                         │
            Region A ingress          Region B ingress
                    │                         │
          API + Portal + Verify     API + Portal + Verify
                    │                         │
              Broker replicas           Broker replicas
                    │                         │
      Regional Postgres (primary)   Regional Postgres (replica/primary)
      Regional Redis                Regional Redis
      Evidence bucket (replicated)  Evidence bucket (replicated)
```

- **Stateless tier:** `apps/api`, `apps/portal`, `apps/verify`, and `apps/site` can run multiple
  replicas behind a load balancer. Sticky sessions are not required.
- **Broker tier:** run 3+ replicas with `DATABASE_URL` and `REDIS_URL` set. Redis provides the
  shared authority-token replay cache, rate limiter, and scheduler leader election. Postgres
  enforces fork-free chains with row locks and unique constraints.
- **Data tier:** use managed Postgres with synchronous or multi-AZ replication and Redis with
  persistence/replication. Keep one writer region per Postgres primary; failover promotes the
  replica and updates the connection secret.
- **Evidence:** store evidence packs in S3-compatible object storage with versioning, Object Lock
  (WORM) where required, and cross-region replication. The broker's `ARCHIVE_DIR` /
  `ARCHIVE_REPLICA_DIR` can keep an additional signed copy.
- **Keys:** keep `BROKER_SIGNING_KEY`, `TESSERA_AUTHORITY_HMAC_SECRET`, `CONTROL_PLANE_ENC_KEY`,
  and `TENANT_SECRET_ENC_KEY` identical across regions. Rotate with the `*_PREVIOUS` / key-history
  windows so receipts and tokens issued before failover still verify.

## Kubernetes

The Helm chart ships HA defaults and a `values-ha.yaml` overlay:

```bash
helm upgrade --install tessera infra/k8s/helm/tessera \
  -f infra/k8s/helm/tessera/values.yaml \
  -f infra/k8s/helm/tessera/values-ha.yaml
```

It includes a PodDisruptionBudget, optional HPA, rolling updates with `maxUnavailable: 0`,
zone/host topology spread, anti-affinity, and preStop drain. Deploy one release per region with
regional secrets/ConfigMaps and a global DNS/load-balancer failover policy.

## Failover checklist

1. Confirm the target region's API `/readyz` reports `database: true, broker: true`.
2. Confirm Redis is reachable and the broker leader is elected in the target region.
3. Promote/point Postgres at the target primary; verify the API can write an audit event.
4. Switch global DNS/load-balancer traffic; keep the old region read-only or drained.
5. Verify a new action can be authorized and a pre-failover receipt still verifies offline.
6. Confirm evidence archive replication lag is within your RPO and run a restore drill.
7. Record the failover and key/token rotation state in the incident log.

## Accepted limits

- Cross-region active-active writes require a globally consistent Postgres or a single writer
  region; do not point two regions at independent primaries for the same tenant.
- RPO/RTO depend on the managed database, Redis persistence, and object-storage replication you
  configure; the application does not provide synchronous cross-region replication.
- Anchoring is best-effort and chain-level; reorg handling remains operator-visible.
