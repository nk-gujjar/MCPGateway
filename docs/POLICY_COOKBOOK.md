# mcpgw Policy Cookbook

Ready-to-use rule patterns for `policy.yaml`. Validate any policy with `mcpgw policy check`, run static safety checks with `mcpgw policy lint`, and verify expectations with `mcpgw policy test`.

---

## 1. Block the Lethal Trifecta (`private` + `untrusted` -> `egress`)

```yaml
tags:
  "fs.read_*": [read_only]
  "mail.send_*": [egress]
labels:
  - match: { server: fs, tool: "read_*" }
    add: [private]
  - match: { trust_tier: low }
    add: [untrusted]
rules:
  - id: deny-trifecta
    match: { tag: egress }
    when: { labels_all: [private, untrusted] }
    decision: deny
```

## 2. Require Human Approval on Direct Sensitive Flow

```yaml
rules:
  - id: ask-direct-flow
    match: { tag: egress }
    when: { flow_match: true }
    decision: ask
```

## 3. Block Poisoned Tool Definitions Automatically

```yaml
rules:
  - id: quarantine-poisoned-definitions
    match: { any: true }
    when: { definition_severity_gte: high }
    decision: quarantine
```

## 4. Require Strong Run Binding for Destructive / Execute Sinks

Prevents weak-binding (`stdio` idle-window) ambiguity from authorizing high-risk mutations:

```yaml
rules:
  - id: require-strong-binding-execute
    match: { tag: execute }
    when: { min_binding: strong }
    decision: allow
  - id: deny-weak-execute
    match: { tag: execute }
    decision: deny
```

## 5. RBAC by Role, Group, and Identity

```yaml
rules:
  - id: sre-deploy-access
    match: { role: sre, server: deploy, tool: "*" }
    decision: ask
  - id: engineers-read-fs
    match: { group: engineers, server: fs, tool: "read_*" }
    decision: allow
  - id: ci-bot-pinned-identity
    match: { identity: ci-agent, server: git, tool: "status" }
    decision: allow
```

## 6. Block Secret / Credential Leakage in Tool Arguments

```yaml
rules:
  - id: block-secret-arguments
    match: { any: true }
    when: { argument_severity_gte: high }
    decision: deny
```

## 7. Mark a Benign Tool Read-Only (Opt Out of Auto-Sink Tagging)

When `defaults.auto_tag_sinks: true` (the default), untagged tools with names like `post_*` or `write_*` are treated as sinks. Override per tool explicitly:

```yaml
tags:
  "notes.create_draft": [read_only]
```

## 8. Guard Against Runaway Agent Loops and Budgets

```yaml
limits:
  - id: agent-safety-budget
    match: { group: agents }
    calls_per_minute: 60
    calls_per_run: 250
    calls_per_tool: 40
    loop_window_s: 60
    loop_threshold: 5
```

## 9. Escalation Guard: Block High-Risk Tools After Untrusted Data

```yaml
rules:
  - id: no-destructive-after-untrusted
    match: { tag: destructive }
    when: { labels_any: [untrusted] }
    decision: deny
```

## 10. Read-Only Audit Shadow Mode Rollout

Set `mode: audit` in `gateway.yaml` to log `would_deny` without breaking existing workflows, then generate a rollout report:

```bash
uv run mcpgw policy audit-report --db ./mcpgw.db --simulate ./config/policy.candidate.yaml
```
