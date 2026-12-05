# Database Connection Pool Exhaustion

Applies to: `postgres-primary`, `pgbouncer`, `checkout-api`, `orders-service`.

## Symptoms and Detection

Typical log signatures include:
- `sqlalchemy.exc.TimeoutError: QueuePool limit of size 20 overflow 10 reached`
- `FATAL: sorry, too many clients already`
- `pgbouncer: client_login_timeout` or `no more connections allowed`
- Downstream `503 Service Unavailable` errors in `checkout-api` or `orders-service`

## Step 1: Verify Active Database Connections

Inspect active vs. idle-in-transaction connections before changing pool settings.
Do not restart PostgreSQL during peak traffic unless failover is approved.

```bash
psql -h postgres-primary.internal -U sre_readonly -d prod -c "SELECT state, count(*) FROM pg_stat_activity GROUP BY state;"
```

## Step 2: Terminate Stuck Idle-in-Transaction Sessions

If `idle in transaction` connections exceed 30 sessions older than 5 minutes, terminate only those stale sessions cleanly.

```bash
psql -h postgres-primary.internal -U sre_admin -d prod -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE state = 'idle in transaction' AND now() - state_change > interval '5 minutes';"
```

## Step 3: Reload PgBouncer Pool Configuration

Reload PgBouncer without dropping existing active transactions to restore connection multiplexing.

```bash
kubectl exec -n database deploy/pgbouncer -- kill -HUP 1
```

## Step 4: Escalate to Primary Failover

If connection saturation persists after terminating idle sessions and reloading PgBouncer, page the Database Reliability Engineer on call and initiate controlled read-replica promotion.

```bash
kubectl rollout status -n database statefulset/postgres-replica
```
