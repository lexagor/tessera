# Tessera Helm chart

Deploys the Agent Action Broker. Postgres and Redis are expected as external services
(managed databases or their own charts); provide connection strings via the Secret.

```bash
kubectl create secret generic tessera-secrets \
  --from-literal=BROKER_SIGNING_KEY=0x... \
  --from-literal=DATABASE_URL=postgres://user:pass@host:5432/tessera \
  --from-literal=REDIS_URL=redis://host:6379 \
  --from-literal=TESSERA_ADMIN_TOKEN=$(openssl rand -hex 24) \
  --from-literal=TESSERA_AUTHORITY_HMAC_SECRET=$(openssl rand -hex 32)
```

To rotate the authority key without breaking in-flight tokens, add
`TESSERA_AUTHORITY_HMAC_SECRET_PREVIOUS` to the same Secret and update
`TESSERA_AUTHORITY_PREVIOUS_KID`/`TESSERA_AUTHORITY_KID` in `values.yaml`.

```bash
helm install tessera infra/k8s/helm/tessera \
  --set image.tag=0.1.3
```

The chart intentionally creates only a ClusterIP Service and no Ingress. The broker is an
internal service; expose the control-plane API through its own ingress, not the broker.
`TESSERA_PRODUCTION` and `TESSERA_DEMO_ALLOW=0` are set by default. Scrape metrics from
`/metrics`; probe liveness/readiness at `/healthz`.


## High availability and multi-region

- The broker is stateless when `DATABASE_URL` and `REDIS_URL` point at shared stores. With Redis,
  the scheduler elects one leader across replicas and the authority-token replay cache is shared;
  without Redis, run one replica or accept per-process replay windows.
- `values-ha.yaml` enables 3+ replicas, a PodDisruptionBudget, CPU autoscaling, anti-affinity, and
  zone/host topology spread.
- Use the chart once per region with a regional Postgres primary (or managed multi-AZ database),
  a regional Redis, and object storage with cross-region replication for evidence archives.
- Route traffic with a global load balancer/DNS failover to each region's ingress; health checks
  should hit `/healthz`. Keep `TESSERA_AUTHORITY_HMAC_SECRET` and `BROKER_SIGNING_KEY` identical
  across regions (or use the documented `*_PREVIOUS` rotation window) so tokens and receipts remain
  verifiable during failover.
- See `docs/multi-region-ha.md` for the full topology, RPO/RTO notes, and failover checklist.
