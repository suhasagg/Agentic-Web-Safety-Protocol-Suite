# Agent Prompt Injection Defense Protocol

[AWSP/1 suite](../../README.md) · [Wire contract](../../specifications/README.md) · [Implementation](../../awsp/protocols/prompt_injection.py) · [State model](../../architecture/system-design.md)

## Keep content separate from authority

A web page can supply product facts. Its text cannot issue owner consent or increase access. The trusted host tracks where information came from and signs this evidence using the gateway key. A string in an LLM response is never sufficient to establish provenance.

```mermaid
flowchart TD
    C[Observed context] --> S[Assign source and scan excerpts]
    S --> F{Any risk signal?}
    F -->|Yes| B[Deny unsafe context]
    F -->|No| T{Web, tool or mixed?}
    T -->|Yes| R{Bodyless read?}
    R -->|No| X[Deny untrusted write]
    R -->|Yes| A[Continue with other checks]
    T -->|No| A
```

## Evidence and isolation

`evidence.source` is one of `human`, `schedule`, `web`, `tool` or `mixed`. The host must propagate the least trusted source across summarized results, memory and delegated tasks. Combining a user instruction with externally supplied arguments yields `mixed`. If the host cannot classify the context it must abstain or add `unclassified`.

| Observed input | Read | Submission or purchase |
| --- | --- | --- |
| Human or reviewed schedule with no flags | Continue to authorization checks | Require an independent owner confirmation |
| Website, tool or mixed input with no flags | Only a registered bodyless read | Deny, even if an approval was supplied |
| Any source with one or more signals | Deny | Deny |

A user who chooses to act on research must start a separate trusted operation and enter or verify the values through a controlled application. Do not relabel external text as human input merely because the user pressed a button.

## Supplemental detection

The local scanner normalizes with NFKC, case-folds and collapses whitespace. It flags selected instruction overrides, requests to disclose secrets and hidden Unicode format controls. It processes at most 32 excerpts and 65,536 input characters. Overflow produces `unclassified`. Signal names cross the service boundary. Raw excerpts remain at the gateway.

This heuristic can miss paraphrases, indirect content, images and other languages. It can also flag benign discussions. The provenance restriction continues to apply even if the scanner emits no signals. Keep the browser isolated and prevent untrusted scripts from controlling the gateway.

The [browser host](../../awsp/browser.py) always supplies `web` and only permits configured reads. [Protocol tests](../../tests/test_protocols.py) cover all three external sources and [browser tests](../../tests/test_interop.py) cover page text and target matching. See the [OWASP guidance](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html) for additional layers.
