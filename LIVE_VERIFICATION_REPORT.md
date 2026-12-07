# Live Market Verification Report — AgentSkills Audit Guard (`agent-skills-guard`)

- **Verification Date:** 2026-12-08 (Cycle 49 — Autonomous Discovery)
- **Domain:** `agent-skills-directories` (`skills.sh` + `grok-build.directory` / Cross-Agent `SKILL.md` Ecosystem)
- **Primary Live Sources Verified via Built-in Browser:**
  1. `https://www.skills.sh/` — **1,690,950 Agent Skills** indexed with 1-command CLI installation (`npx skills add <owner/repo>`). Top independent skill repos reach **1.2M–7.8M installs** (`mattpocock/skills` 7.8M total, `101-skills/superpowers` 4.5M total, `uizze.sh` 1.2M). Dedicated **"Audits"** top-level navigation confirms security auditing is a first-class concern.
  2. `https://grok-build.directory/` (formerly `cursor.directory`) — **10.9k+ plugins from 99.2k+ developers** (MCP servers, skills, rules). Proven freemium funnel verified live on #4 trending (`Uizze`: free UI/UX skills -> optional paid MCP access).

## Market Gap & Product Strategy
With 1.69M+ community `SKILL.md` packages executable across Claude Code, Cursor/Grok Build, Gemini CLI, and Windsurf, teams face acute supply-chain risks: hidden prompt injections, zero-width Unicode obfuscation, `curl | sh` / `powershell -enc` payloads, `~/.ssh` / `.env` exfiltration, and bloated `SKILL.md` context windows.

**AgentSkills Audit Guard** ships as a **multi-skill `skills.sh`-native repository** containing 3 high-intent skills:
1. `skill-audit-guard` (with zero-dependency pure-Python static security auditor `scripts/audit_skill.py` checking 10 deterministic security & spec rules).
2. `ai-compliance-gate` (EU AI Act Art. 50 + KR AI Basic Act Art. 31 compliance checklist skill).
3. `agent-finops-guard` ($O(N^2)$ agent loop + MCP schema token-budget optimization skill).

## Monetization Plan (Zero Upfront Cost)
- **Free MIT Multi-Skill Pack (`npx skills add OnTechnologyCo/agent-skills-guard`):** Organic distribution via `skills.sh` and `grok-build.directory`, cross-linking users to our live `OnTechnologyCo` Pro tools (`mcp-shield-guard`, `ai-act-compliance-gate`, `agentloop-cost-calculator`).
- **Pro Enterprise Skill Policy & SARIF CI Pack ($19 one-time on authenticated `itch.io` `OnTechnologyCo` / MCP Marketplace).**
- **Cycle 50 Live Shipping Plan:** Publish `OnTechnologyCo/agent-skills-guard` + Release `v1.0.0` + interactive GitHub Pages `SKILL.md` Security Auditor Playground (`innerHTML` = 0).
