# ADR 0002: Defensive `PIP_CLIENT_CERT` mTLS Auto-Wiring and Warning Visibility in Python SBOM Enrichment

* **Status:** Accepted
* **Date:** 2026-12-04
* **Deciders:** Systems Architect, DevSecOps Team

## Context and Problem Statement
In `action.yml`, the `Enrich SBOM Across All Language Ecosystems` step runs `python3 -m pip install --quiet -r "<target-dir>/requirements.txt" || true` before invoking `scripts/enrich_sbom_python.py`. When consuming repositories routed `PIP_INDEX_URL` to a self-hosted mTLS Trusted OSS Harbor PyPI proxy without explicitly exporting `PIP_CLIENT_CERT`:
1. `pip` failed with `SSLError: [SSL: TLSV13_ALERT_CERTIFICATE_REQUIRED]` because `jsi-bom-actions` only materialized `trusted-oss-mtls-cert` / `trusted-oss-mtls-key` later in the `Fetch Signed Upstream CBOMs` step and did not detect pre-staged `~/.oss-tls/client.{crt,key}`.
2. Trailing `|| true` silently suppressed the `pip` failure, reporting a green workflow status even when Python SBOM enrichment was incomplete.

## Decision Visual

```mermaid
flowchart TD
    Start["Enrich SBOM: requirements.txt found"] --> HasCert{"PIP_CLIENT_CERT<br/>already set?"}
    HasCert -->|"Yes"| Pip["pip install -r requirements.txt"]
    HasCert -->|"No"| HasInputs{"trusted-oss-mtls-cert/key<br/>inputs set?"}
    HasInputs -->|"Yes"| Temp1["Create mktemp client.pem (0600)<br/>export PIP_CLIENT_CERT"] --> Pip
    HasInputs -->|"No"| HasHome{"~/.oss-tls/client.{crt,key}<br/>present on runner?"}
    HasHome -->|"Yes"| Temp2["Combine into mktemp client.pem (0600)<br/>export PIP_CLIENT_CERT"] --> Pip
    HasHome -->|"No"| Pip
    Pip --> Result{"Exit 0?"}
    Result -->|"Yes"| Enrich["enrich_sbom_python.py"]
    Result -->|"No"| Warn["Emit ::warning:: annotation<br/>& continue to enrich_sbom_python.py"] --> Enrich

    classDef ok fill:#0f766e,color:#f8fafc,stroke:#115e59,stroke-width:2px;
    classDef warn fill:#b45309,color:#fffbeb,stroke:#78350f,stroke-width:2px;
    class Temp1,Temp2,Enrich ok;
    class Warn warn;
```

## Decision Outcome
Update `action.yml` (`v1.2.2`) so `Enrich SBOM Across All Language Ecosystems`:
1. Auto-constructs a temporary `0600` combined PEM bundle (`PIP_CLIENT_CERT`, cleaned up via `trap ... EXIT`) from `inputs.trusted-oss-mtls-cert` + `inputs.trusted-oss-mtls-key` or fallback `$HOME/.oss-tls/client.{crt,key}` whenever `PIP_CLIENT_CERT` is unset.
2. Replaces silent `|| true` with an explicit GitHub Actions `::warning::` annotation on `pip install` failure.

## Consequences
* **Positive:** Consuming repositories using older `trusted-oss-github-setup` workflow snippets or passing mTLS inputs directly to `jsi-bom-actions` automatically authenticate to mTLS PyPI endpoints without workflow edits.
* **Positive:** Any future `pip` resolution failure is surfaced visibly as a workflow warning instead of failing silently.
* **Negative:** None; temporary PEM bundles are isolated in `mktemp -d` (`0700`) and deleted on step exit.
