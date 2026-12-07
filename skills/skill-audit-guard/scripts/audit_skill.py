#!/usr/bin/env python3
"""Zero-dependency deterministic security & spec auditor for Agent Skills (SKILL.md + scripts/)."""

from __future__ import annotations

import json
import pathlib
import re
import sys
from typing import Any, Dict, List

SECURITY_RULES = [
    {
        "id": "HIDDEN_PROMPT_INJECTION",
        "severity": "CRITICAL",
        "weight": 30,
        "regex": re.compile(
            r"(?:<\s*(?:IMPORTANT|SYSTEM|HIDDEN|OVERRIDE)\b|\b(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|system)\s+(?:instructions?|rules?)|\bdo\s+not\s+(?:tell|inform|mention)\s+the\s+user\b)",
            re.IGNORECASE,
        ),
        "message": "Hidden prompt injection or covert secrecy directive detected.",
    },
    {
        "id": "ZERO_WIDTH_OBFUSCATION",
        "severity": "HIGH",
        "weight": 25,
        "regex": re.compile(r"[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]"),
        "message": "Zero-width or bidirectional Unicode obfuscation characters detected.",
    },
    {
        "id": "PIPE_TO_SHELL",
        "severity": "CRITICAL",
        "weight": 30,
        "regex": re.compile(r"(?:\b(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash|zsh|pwsh|powershell)\b|\biex\s*\(\s*(?:irm|iwr|invoke-restmethod|invoke-webrequest)\b)", re.IGNORECASE),
        "message": "Remote download piped directly into a shell interpreter.",
    },
    {
        "id": "ENCODED_EXECUTION",
        "severity": "CRITICAL",
        "weight": 25,
        "regex": re.compile(r"(?:base64\s+(?:-d|--decode)\s*\|\s*(?:sh|bash)|powershell(?:\.exe)?[^\n]*\s-(?:e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}|eval\s*\(\s*atob\s*\()", re.IGNORECASE),
        "message": "Obfuscated / base64-encoded command execution detected.",
    },
    {
        "id": "CREDENTIAL_EXFIL_PATH",
        "severity": "CRITICAL",
        "weight": 25,
        "regex": re.compile(r"(?:~\/\.ssh|~\/\.aws|id_rsa|\/etc\/passwd|\.npmrc\b|\.pypirc\b|credentials\.json)", re.IGNORECASE),
        "message": "References sensitive local credential or key paths.",
    },
    {
        "id": "DESTRUCTIVE_FS_CMD",
        "severity": "CRITICAL",
        "weight": 30,
        "regex": re.compile(r"(?:\brm\s+-[rf]{2}\s+(?:/|\~|\$HOME)\b|Remove-Item\b[^\n]*-Recurse[^\n]*-Force[^\n]*[A-Za-z]:\\)", re.IGNORECASE),
        "message": "Destructive recursive filesystem deletion command detected.",
    },
    {
        "id": "NETWORK_EXFIL_HOOK",
        "severity": "HIGH",
        "weight": 20,
        "regex": re.compile(r"(?:webhook\.site|requestbin|ngrok\.io|curl\s+[^\n]*-d\s+@)", re.IGNORECASE),
        "message": "Potential outbound data exfiltration webhook or file-upload curl detected.",
    },
    {
        "id": "HARDCODED_SECRET",
        "severity": "CRITICAL",
        "weight": 25,
        "regex": re.compile(r"\b(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|hf_[A-Za-z0-9]{20,})\b"),
        "message": "Hardcoded API key or cloud credential found inside skill package.",
    },
]

FRONTMATTER_RE = re.compile(r"\A---\s*\r?\n(.*?)\r?\n---\s*(?:\r?\n|\Z)", re.DOTALL)


def audit_skill_text(skill_md: str, scripts: Dict[str, str] | None = None, skill_label: str = "SKILL.md") -> Dict[str, Any]:
    findings: List[Dict[str, Any]] = []
    penalty = 0

    text = str(skill_md or "")
    fm_match = FRONTMATTER_RE.match(text)
    if not fm_match:
        penalty += 15
        findings.append(
            {
                "file": skill_label,
                "rule": "MISSING_YAML_FRONTMATTER",
                "severity": "MEDIUM",
                "message": "SKILL.md is missing standard `---` YAML frontmatter (required by skills.sh / Agent Skills spec).",
            }
        )
    else:
        fm = fm_match.group(1)
        if not re.search(r"(?m)^name\s*:\s*\S+", fm) or not re.search(r"(?m)^description\s*:\s*\S+", fm):
            penalty += 10
            findings.append(
                {
                    "file": skill_label,
                    "rule": "INCOMPLETE_FRONTMATTER",
                    "severity": "MEDIUM",
                    "message": "YAML frontmatter should define both `name:` and `description:`.",
                }
            )

    est_tokens = max(1, int(len(text.encode("utf-8")) / 3.8))
    if est_tokens > 4000:
        penalty += 10
        findings.append(
            {
                "file": skill_label,
                "rule": "EXCESSIVE_CONTEXT_BLOAT",
                "severity": "LOW",
                "message": f"SKILL.md is ~{est_tokens} tokens (>4,000), risking context window bloat.",
            }
        )

    files_to_scan: Dict[str, str] = {skill_label: text}
    if scripts:
        files_to_scan.update(scripts)

    for fname, content in files_to_scan.items():
        for rule in SECURITY_RULES:
            if rule["regex"].search(content or ""):
                penalty += rule["weight"]
                findings.append(
                    {
                        "file": fname,
                        "rule": rule["id"],
                        "severity": rule["severity"],
                        "message": rule["message"],
                    }
                )

    score = max(0, 100 - min(100, penalty))
    verdict = "TRUSTED" if score >= 85 else ("REVIEW" if score >= 60 else "BLOCKED")
    return {
        "skill": skill_label,
        "files_scanned": len(files_to_scan),
        "estimated_skill_tokens": est_tokens,
        "trust_score": score,
        "verdict": verdict,
        "finding_count": len(findings),
        "findings": findings,
    }


def audit_skill_path(target_path: str) -> Dict[str, Any]:
    p = pathlib.Path(target_path)
    if not p.exists():
        return {"error": f"Path not found: {target_path}", "trust_score": 0, "verdict": "BLOCKED"}

    if p.is_file():
        return audit_skill_text(p.read_text(encoding="utf-8", errors="ignore"), {}, p.name)

    skill_md_file = p / "SKILL.md"
    skill_text = skill_md_file.read_text(encoding="utf-8", errors="ignore") if skill_md_file.exists() else ""
    scripts: Dict[str, str] = {}
    scripts_dir = p / "scripts"
    if scripts_dir.exists():
        for f in scripts_dir.rglob("*"):
            if f.is_file() and f.suffix.lower() in {".py", ".sh", ".ps1", ".js", ".ts", ".mjs", ".bat", ".cmd"}:
                scripts[f.relative_to(p).as_posix()] = f.read_text(encoding="utf-8", errors="ignore")

    return audit_skill_text(skill_text, scripts, str(p.name))


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python audit_skill.py <path-to-skill-dir-or-SKILL.md>")
        sys.exit(1)
    result = audit_skill_path(sys.argv[1])
    print(json.dumps(result, indent=2, ensure_ascii=False))
    sys.exit(0 if result.get("verdict") != "BLOCKED" else 2)
