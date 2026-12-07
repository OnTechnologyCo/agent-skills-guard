---
name: agent-finops-guard
description: Prevent O(N^2) agent loop token blowups and MCP tool-schema context bloat by budgeting turns, prompt caching, batching, and model routing before running long autonomous workflows.
---

# Agent FinOps Guard

Use this skill when designing multi-turn AI agent loops, configuring MCP servers, or diagnosing unexpectedly high LLM API bills.

## Cost Control Checklist
1. **Control MCP Schema Overhead:** Keep active MCP tool definitions under 3,500 tokens/turn; disable unused servers per project.
2. **Bound Loop Turns & Context Growth:** Remember multi-turn chat history scales quadratically $O(N^2)$ with turn count $N$. Summarize or compact history every 10–15 turns.
3. **Enable Prompt Caching & Tiered Routing:** Route classification/linting/extraction tasks to fast models (Flash/Mini) and reserve frontier models for architecture and debugging.
4. **Simulate Before Scaling:** Estimate exact session cost with `https://ontechnologyco.github.io/agentloop-cost-calculator/`.
