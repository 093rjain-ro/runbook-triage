# Bad Deployment Rollback and CrashLoopBackOff

Applies to: `payments-service`, `checkout-api`, `api-gateway`, `kubernetes`.

## Symptoms and Detection

Look for these signals immediately following a deployment:
- `CrashLoopBackOff` or `OOMKilled` (exit code 137) on newly scheduled pods
- `502 Bad Gateway` or `upstream prematurely closed connection` at `api-gateway`
- Rapid container restart count increase within 5 minutes of rollout

## Step 1: Inspect Recent Rollout History and Pod Events

Confirm the failing revision and verify whether pods are exiting due to `OOMKilled` or application panic.

```bash
kubectl rollout history deployment/payments-service -n production
```

## Step 2: Execute Safe Rollback to Previous Revision

If error rates exceed 2% or pods are in `CrashLoopBackOff` within 15 minutes of deployment, roll back immediately to the last known good revision.

```bash
kubectl rollout undo deployment/payments-service -n production
```

## Step 3: Verify Pod Readiness After Rollback

Watch the rollout status and confirm zero 502 responses from `api-gateway` for 3 consecutive minutes.

```bash
kubectl rollout status deployment/payments-service -n production --timeout=180s
```
