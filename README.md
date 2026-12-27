# acm-cloudflare-cert-sync

Keeps a Cloudflare zone's custom TLS certificate in sync with a certificate in AWS ACM. It runs as a Kubernetes CronJob: it exports the cert from ACM and uploads it to Cloudflare only when Cloudflare is missing it or holds an older one, and it warns when the certificate is getting close to expiry.

I built this after doing ACM-to-Cloudflare certificate renewals by hand. Manual renewals are easy to forget, and a forgotten edge certificate means an outage. This closes that gap. It's generic — no domains, zone IDs, or ARNs are baked in; everything comes from environment variables.

## How it works

1. Export the certificate (full chain + private key) from ACM.
2. Decrypt the exported private key with the export passphrase (ACM returns it encrypted).
3. Look up the matching custom certificate on the Cloudflare zone.
4. Upload only if Cloudflare is missing it or its copy expires earlier — so re-runs are a no-op.
5. Exit with a warning status if the certificate expires within a threshold, so a scheduled run can alert.

## Which certificates ACM can export

ACM can only export **private** certificates (issued by an ACM Private CA) or **imported** certificates. Public, Amazon-issued certificates cannot be exported. If your source is a public ACM cert, store the material (cert, chain, key) in AWS Secrets Manager instead and adapt `export_from_acm` to read from there — the Cloudflare side is identical.

## Configuration

All via environment variables:

| Variable | Required | Description |
| --- | --- | --- |
| `ACM_CERTIFICATE_ARN` | yes | ARN of the exportable ACM certificate |
| `ACM_EXPORT_PASSPHRASE` | yes | Passphrase used to encrypt the exported private key |
| `CLOUDFLARE_API_TOKEN` | yes | Token scoped to the zone with SSL and Certificates: Edit |
| `CLOUDFLARE_ZONE_ID` | yes | Target Cloudflare zone |
| `PRIMARY_HOSTNAME` | yes | Hostname used to match the existing Cloudflare certificate |
| `AWS_REGION` | no | Defaults to us-east-1 |
| `EXPIRY_WARN_DAYS` | no | Warn threshold in days (default 21) |

## Run locally

```
pip install -r requirements.txt
export ACM_CERTIFICATE_ARN=... ACM_EXPORT_PASSPHRASE=... \
       CLOUDFLARE_API_TOKEN=... CLOUDFLARE_ZONE_ID=... PRIMARY_HOSTNAME=example.com
python cert_sync.py
```

## Build and deploy

```
docker build -t <your-registry>/acm-cloudflare-cert-sync:latest .
docker push <your-registry>/acm-cloudflare-cert-sync:latest
```

The CronJob in `deploy/cronjob.yaml` runs it daily. It reads non-secret config from a ConfigMap (`cert-sync-config`) and secrets from a Secret (`cert-sync-secrets`), and uses a service account bound to an IAM role (IRSA) that allows `acm:ExportCertificate` on the certificate. Create the ConfigMap and Secret separately — don't commit real values.

## Permissions

- AWS: `acm:ExportCertificate` on the certificate ARN, granted via IRSA.
- Cloudflare: an API token scoped to the zone with SSL and Certificates: Edit.

## License

MIT
