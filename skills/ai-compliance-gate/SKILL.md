---
name: ai-compliance-gate
description: Pre-release compliance checklist for EU AI Act (Article 50 transparency & high-risk screening) and Korea AI Basic Act (Article 31 AI-generated labeling & high-impact AI review) before shipping AI features or agents.
---

# AI Compliance Gate (EU AI Act & KR AI Basic Act)

Use this skill before releasing any user-facing generative AI feature, autonomous agent, or synthetic media pipeline.

## Mandatory Pre-Release Checks
1. **Transparency & Labeling (EU Art. 50 / KR Art. 31):** Confirm AI-generated text, images, audio, and video carry both user-visible disclosure and machine-readable provenance metadata.
2. **High-Risk / High-Impact Screening:** Verify whether the feature touches hiring/resume screening, credit scoring, biometric identification, healthcare diagnosis, or critical infrastructure. If yes, require human-in-the-loop oversight and audit logging.
3. **PII & Secret Redaction:** Ensure user prompts and tool payloads scrub personal identifiers (emails, phone numbers, national IDs, API tokens) before invoking external LLM APIs.
4. **Automated CI Gate:** Wire `OnTechnologyCo/ai-act-compliance-gate` into GitHub Actions for continuous compliance verification on every PR.
