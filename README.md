# Infrastructure Audit Tool (v4.0)
### A Mirage-Immune Active Reconnaissance Engine

An active network reconnaissance script designed to look past the deceptive edge configurations of modern firewalls, CDNs, and Anycast networks.

Unlike traditional scanners that jump to conclusions based on raw TCP handshakes, v4.0 utilizes a strict **Observation-Based Detection Flags Engine** to map discrete technical indicators without relying on high-risk binary guessing games.

## Features
* **Hallucination-Proof:** Explicitly identifies edge framework signatures (Google `gws`/`esf`, AWS CloudFront, Cloudflare, Imperva) to prevent misclassifying Anycast proxy points as exposed single-origins.
* **Neutral Signal Handling:** Disconnects stable network states (like low TTL variance) from false-positive exposure alerts.
* **Multi-Layer Verification:** Cross-references active HTTP GET baselines, multi-method protocol probes (`OPTIONS` / `TRACE`), TLS identity parsing, and raw TCP banner grabs.

## Usage
```bash
python profes.py <domain>
