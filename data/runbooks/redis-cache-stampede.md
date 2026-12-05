# Redis Cache Stampede and Eviction Storm

Applies to: `redis-session`, `auth-service`, `catalog-api`.

## Symptoms and Detection

Common indicators include:
- `redis.exceptions.ReadOnlyError: You can't write against a read only replica`
- `redis.exceptions.TimeoutError: Timeout reading from socket`
- `OOM command not allowed when used memory > 'maxmemory'`
- Surge in `auth-service` login latency and downstream cache misses

## Step 1: Check Redis Memory and Replication Role

Verify whether the Redis endpoint shifted to `role:slave` or hit `maxmemory` eviction limits.

```bash
redis-cli -h redis-session.internal INFO memory
```

## Step 2: Verify Sentinel Master Election

Confirm which node Redis Sentinel currently considers the active master before restarting clients.

```bash
redis-cli -h redis-sentinel.internal -p 26379 SENTINEL get-master-addr-by-name mymaster
```

## Step 3: Enable Degraded Cache-Bypass Circuit Breaker

Flip the feature flag to allow `auth-service` to bypass non-critical session caching while Redis recovers.

```bash
kubectl set env deployment/auth-service -n production CACHE_BYPASS_MODE=true
```
