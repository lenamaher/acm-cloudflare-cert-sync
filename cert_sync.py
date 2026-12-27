#!/usr/bin/env python3
"""Sync a TLS certificate from AWS ACM to a Cloudflare zone as a custom certificate.

Flow:
  1. Export the certificate (full chain + private key) from ACM.
  2. Decrypt the exported private key with the export passphrase (ACM encrypts it).
  3. Compare against the certificate currently on the Cloudflare zone.
  4. Upload only if Cloudflare is missing it or holds an older one (idempotent).
  5. Exit with a warning status if the certificate is close to expiry.

Designed to run as a Kubernetes CronJob. Configured entirely through environment
variables; no site-specific values are baked in.

Note: ACM can only export private certificates (ACM Private CA) or imported
certificates. Public Amazon-issued certs cannot be exported - for those, source
the material from Secrets Manager instead (see README).
"""

from __future__ import annotations

import datetime as dt
import os
import sys

import boto3
import requests
from cryptography import x509
from cryptography.hazmat.primitives import serialization

CF_API = "https://api.cloudflare.com/client/v4"


def env(name, default=None, required=False):
    value = os.environ.get(name, default)
    if required and not value:
        sys.exit(f"Missing required environment variable: {name}")
    return value


def export_from_acm(region, arn, passphrase):
    """Return (full_chain_pem, unencrypted_key_pem) for an exportable ACM cert."""
    acm = boto3.client("acm", region_name=region)
    resp = acm.export_certificate(CertificateArn=arn, Passphrase=passphrase.encode())
    # ACM returns the private key encrypted with the passphrase; Cloudflare needs it plain.
    key = serialization.load_pem_private_key(
        resp["PrivateKey"].encode(), password=passphrase.encode()
    )
    key_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()
    full_chain = resp["Certificate"].strip() + "\n" + resp.get("CertificateChain", "").strip() + "\n"
    return full_chain, key_pem


def cert_not_after(cert_pem):
    return x509.load_pem_x509_certificate(cert_pem.encode()).not_valid_after_utc


def cf_request(method, path, token, **kwargs):
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    resp = requests.request(method, f"{CF_API}{path}", headers=headers, timeout=30, **kwargs)
    body = resp.json()
    if not body.get("success", False):
        sys.exit(f"Cloudflare API error ({resp.status_code}): {body.get('errors')}")
    return body["result"]


def find_existing_cert(zone, token, hostname):
    """Return the custom cert whose hosts cover `hostname`, or None."""
    for cert in cf_request("GET", f"/zones/{zone}/custom_certificates", token):
        if hostname in cert.get("hosts", []):
            return cert
    return None


def upload_cert(zone, token, bundle, key, existing_id=None):
    payload = {"certificate": bundle, "private_key": key}
    if existing_id:
        return cf_request("PATCH", f"/zones/{zone}/custom_certificates/{existing_id}",
                          token, json=payload)
    return cf_request("POST", f"/zones/{zone}/custom_certificates", token, json=payload)


def main():
    region = env("AWS_REGION", "us-east-1")
    arn = env("ACM_CERTIFICATE_ARN", required=True)
    passphrase = env("ACM_EXPORT_PASSPHRASE", required=True)
    token = env("CLOUDFLARE_API_TOKEN", required=True)
    zone = env("CLOUDFLARE_ZONE_ID", required=True)
    hostname = env("PRIMARY_HOSTNAME", required=True)
    warn_days = int(env("EXPIRY_WARN_DAYS", "21"))

    bundle, key = export_from_acm(region, arn, passphrase)
    new_expiry = cert_not_after(bundle)
    days_left = (new_expiry - dt.datetime.now(dt.timezone.utc)).days
    print(f"ACM certificate for {hostname} expires {new_expiry.date()} ({days_left} days left).")

    existing = find_existing_cert(zone, token, hostname)
    if existing:
        current = dt.datetime.fromisoformat(existing["expires_on"].replace("Z", "+00:00"))
        if current >= new_expiry:
            print("Cloudflare already holds an equal-or-newer certificate. Nothing to do.")
            return 2 if days_left < warn_days else 0
        print(f"Updating existing Cloudflare certificate {existing['id']}.")
        upload_cert(zone, token, bundle, key, existing_id=existing["id"])
    else:
        print("No matching certificate on Cloudflare. Uploading a new one.")
        upload_cert(zone, token, bundle, key)

    print("Done.")
    return 2 if days_left < warn_days else 0


if __name__ == "__main__":
    sys.exit(main())
