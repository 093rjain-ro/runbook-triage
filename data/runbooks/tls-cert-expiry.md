# Ingress TLS Certificate Expiry

Applies to: `ingress-nginx`, `cert-manager`, `api-gateway`.

## Symptoms and Detection

Watch for TLS handshake failures across edge proxies:
- `x509: certificate has expired or is not yet valid`
- `SSL_do_handshake() failed` in `ingress-nginx`
- Sudden drop in external client traffic with elevated TLS alert counts

## Step 1: Inspect Certificate Expiration and Order Status

Check `cert-manager` certificate readiness and pending ACME challenges.

```bash
kubectl get certificate -A -o wide
```

## Step 2: Trigger Controlled Certificate Renewal

Annotate or renew the affected certificate secret via `cmctl` without restarting ingress controllers.

```bash
cmctl renew prod-api-tls -n ingress-nginx
```
