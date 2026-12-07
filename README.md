# AgentSkills Audit Guard (`agent-skills-guard`)

**Zero-dependency `skills.sh`-native Multi-Skill Pack & Static Security Auditor for `SKILL.md` + `scripts/`.**  
Audit community Agent Skills before installing them in Claude Code, Cursor / Grok Build, Gemini CLI, or Windsurf — catch hidden prompt injections, zero-width Unicode steganography, `curl | sh` / `powershell -enc` payloads, `~/.ssh`/`.env` credential exfiltration, and context bloat locally.

- **Live Interactive `SKILL.md` Auditor Playground:** https://ontechnologyco.github.io/agent-skills-guard/
- **Download Release `v1.0.0`:** https://github.com/OnTechnologyCo/agent-skills-guard/releases/latest

## 1-Command Install (`skills.sh` Compatible)
```bash
npx skills add OnTechnologyCo/agent-skills-guard
```

## Included Skills (3)
| Skill | Path | Purpose |
|---|---|---|
| `skill-audit-guard` | [`skills/skill-audit-guard/SKILL.md`](./skills/skill-audit-guard/SKILL.md) | 10-rule zero-dependency Python static security auditor (`scripts/audit_skill.py`) |
| `ai-compliance-gate` | [`skills/ai-compliance-gate/SKILL.md`](./skills/ai-compliance-gate/SKILL.md) | EU AI Act Art. 50 & KR AI Basic Act Art. 31 pre-release compliance checklist |
| `agent-finops-guard` | [`skills/agent-finops-guard/SKILL.md`](./skills/agent-finops-guard/SKILL.md) | $O(N^2)$ agent loop & MCP tool-schema token budget guardrail |

## Run Local CLI Auditor & Tests
```bash
python skills/skill-audit-guard/scripts/audit_skill.py skills/ai-compliance-gate
python -m unittest -v test_audit_skill.py
```

## License
MIT License — Copyright (c) 2026 OnTechnologyCo.
