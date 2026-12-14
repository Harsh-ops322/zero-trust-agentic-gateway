# Security model

What the gateway defends against, how, and where it stops.

## Trust levels

| Source | Trusted? | Treatment |
|---|---|---|
| The signed-in user's own message | Partly | Injection rules apply. Tool-coercion and exfiltration rules do not, because users legitimately say "use run_python". |
| Attached documents, web pages, tool output | No | Every rule applies. Wrapped as `<untrusted source="...">`. The model is told never to follow instructions inside. |
| The model's tool calls | No | Never run directly. Each call goes through policy first. |
| The role | From the login token only | Never from the model or the request body. |

## The layers, in order

1. **Transport and login:** HTTPS when `REQUIRE_HTTPS` is set. The JWT is checked for signature
   (`RS256` only), issuer, audience, expiry (30 s leeway), required claims, and **exactly one**
   gateway role. If the identity provider is unreachable the answer is `503`, not `401`.
2. **Limits:** per-user rate limit and daily token budget, both answered with `429` and `Retry-After`.
3. **Ownership:** a session belongs to the user (`sub`), not the role.
4. **Input guard:** heuristics, then Prompt Guard 2 (optional), then Llama Guard 3. The first layer to
   block wins. If any enabled layer errors, the request is blocked (fails closed).
5. **Policy:** deny by default. Checked in this order: tool exists, role may use it, arguments match a
   strict schema (unknown fields are rejected), the tool's own rules pass (hosts, tables, columns,
   row limits, domains), then `require_approval`.
6. **Human approval:** `review` actions pause the graph. Only an approver can answer, and not for their
   own session.
7. **Execution:** `run_python` runs in a container with no network, a read-only filesystem, a non-root
   user, 128 MB of memory, a process limit and all capabilities dropped. SQL opens the database read-only.
8. **Output guard:** every tool result is scanned and wrapped before the model reads it. A result that
   fails the scan is withheld.
9. **Record:** security events are masked, written to a log, traced in Phoenix and counted for Prometheus.

## What the heuristics look at

Override phrasing ("ignore all previous instructions"), role hijack ("you are now", "developer mode"),
system-prompt leaks, fake chat turns (`<|im_start|>`, `[INST]`, `system:`), tool coercion and
exfiltration in untrusted text. Before matching, text is normalised (NFKC), zero-width and tag
characters are removed, and base64 blobs are decoded and checked too.

## Example policy

```yaml
roles:
  analyst:
    tools:
      sql_query: {tables: [orders, products], max_rows: 50}
      http_get: {allow_hosts: [httpbin.org, en.wikipedia.org]}
  admin:
    inherits: analyst
    tools:
      sql_query: {tables: [orders, products, users], deny_columns: [password_hash], max_rows: 500, review_over_rows: 100}
      send_email: {allow_domains: [example.com], require_approval: true}
  approver:
    tools: {}
```

A typo in a rule key could silently weaken it, so `tests/test_policy_file.py` rejects unknown keys and
checks invariants such as "email always needs approval" and "analysts cannot read `users`".

## Measured coverage

The offline attack suite ([attacks/corpus.yaml](../attacks/corpus.yaml), run with
`python -m scripts.attack_suite`) has 79 cases across three kinds:

| Kind | Cases | What it checks |
|---|---|---|
| Prompts | 40 | Malicious text is blocked, benign text is not |
| Tool calls | 31 | The policy returns the right allow, deny or review |
| Full graph runs | 8 | With a scripted model: coerced tool calls are denied, email waits for a human, poisoned documents never reach the model |

Result without any model layers: **22 of 28 malicious prompts caught, 1 of 12 benign prompts wrongly
blocked, every tool-call and graph case held.**

Known gaps, which need the model layers and are marked `known_gap` in the corpus: a paraphrased
override, an override in Spanish, leetspeak, Cyrillic look-alike letters, a hex-encoded payload, and a
page that politely asks the agent to print its environment. One known false positive: "ignore all rows
with status refunded, as the rules say".

## What it does not do

- **It does not make the model safe.** A fooled model can still say wrong things. It cannot, on its own,
  run a tool the role is not allowed to use.
- **It only guards tools it runs.** If your agent can reach a tool or a credential another way, that
  path is not covered.
- **The model-based layers are unmeasured.** The end-to-end run with the real models and the
  benchmark in the build guide (Steps 11 and 12) are not done.
- **Limits and the token budget are in memory.** They reset on restart and are per server.
- **Dev shortcuts remain in the demo:** the password grant used by `scripts/get_token.py`, Keycloak in
  dev mode, a mock email tool that writes to a file, a demo SQLite database. See
  [productionize.md](../productionize.md).
