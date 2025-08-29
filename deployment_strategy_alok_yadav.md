
# Project Guardian 2.0 — Real‑time PII Defense (Deployment Strategy)

## Goal
Identify and redact PII (per spec) from data streams with minimal latency and easy adoption across heterogeneous services.

## Where It Lives (Recommended: **API Gateway Plugin + Sidecar**)
- **Primary**: An **API Gateway plugin** (e.g., NGINX/OpenResty, Kong, Envoy) that inspects request/response bodies and headers on ingress/egress. This gives immediate coverage for external APIs, partner callbacks, and mobile/web backends with **zero app changes**.
- **Secondary**: A lightweight **Sidecar** (DaemonSet for node-local agents on K8s) for **internal service‑to‑service traffic** and batch/log pipelines where gateway coverage is incomplete. The sidecar exposes `POST /redact` (SSE compatible) and a `stream-redact` gRPC call for high‑throughput services.

## Data Path
1. **Ingress** → Gateway plugin intercepts payloads.
2. **Detect** → Run regex (phones, Aadhaar, passport, UPI) first. If found, classify as PII and mask in‑place.
3. **Hybrid** → For text blobs (logs, notes), use an embedded NER model (spaCy small or onnx‑quantized transformer) loaded into the sidecar process for sub‑10ms inference per chunk. Apply **combinatorial rules** (name+email, email+IP, etc.).
4. **Redact** → Apply deterministic masks:
   - Phone: `98XXXXXX10`
   - Aadhaar: `XXXX XXXX 9012`
   - Passport: `PXXXXX67`
   - UPI: `loXXXX@bank`
   - Email: `joXXXX@domain` (only when combinatorial criteria met)
   - Address/IP/Device: tokenized redaction.
5. **Emit** → Forward the sanitized payload to upstream services and mirror a **redaction event** to an audit topic.

## Why This Placement
- **Latency**: In‑proc plugin avoids hop cost (<1–3 ms for regex + rules on typical bodies). Heavy text goes to local sidecar over loopback (<0.5 ms).
- **Scalability**: Horizontally scales with gateway/sidecar replicas; CPU‑bound work is vectorized and chunked.
- **Cost**: No centralized GPU/LLM; small CPU models + regex keep infra cheap.
- **Blast Radius**: Sanitization occurs **before** logs/metrics capture; prevents PII from entering observability stores.
- **Ease of Integration**: Works without touching app code. Opt‑out paths for known safe routes via route annotations.

## Rollout Plan
1. **Shadow Mode** (no mutation): only detect + log redaction candidates with confidence & diff snippets.
2. **Canary**: Enable redaction for % of routes; monitor false positives via feedback headers and developer console.
3. **Full**: Enforce on all ingress/egress; blocklist routes with repeated violations.
4. **SOPs**: Ship a Bento dashboard: recent redactions (SSE), ruleset versions, per‑service latency, false‑positive review queue.
5. **Versioning**: Rules in Git (semver). Hot‑reload via config map / Gateway CRDs.

## Failure & Safety
- **Timeout Budget**: Hard 50–100 ms budget per payload; fallback to pass‑through with PII **hash‑mask** and alert.
- **Idempotence**: Add `x-redacted: true` header to avoid double‑redaction loops.
- **Data Residency**: No payload stored; only metadata (counts, types) for 7 days.
- **PII Unit Tests**: Contract tests run in CI on rule changes; dataset mimics spec including **non‑PII** cases (email alone, first name only).

## Interfaces
- **REST**: `POST /redact` → `{data: <json|string>}` → `{data: <redacted>, is_pii: bool, details: {...}}`
- **gRPC**: `Redact(Stream<Chunk>) → Stream<Chunk>` for log pipelines.
- **Kinesis/Kafka**: Stream processor for historical backfills.

## Observability
- Prometheus metrics: `pii_detected_total{type}`, `pii_fp_total`, p95 latency.
- Structured logs of diffs with **context-free** snippets (no full texts).
- SLOs: F1 ≥ 0.90, p95 latency ≤ 10 ms for 256 KB payloads.

## Extensibility
- Add rule packs per country (e.g., SSN, SIN) using feature flags.
- Per‑field **allowlist** for non-sensitive payload keys (order/product IDs) to reduce false positives.
- Developer SDK (JS/Python) for **client-side pre-sanitization** in internal tools to stop PII entering web logs.

