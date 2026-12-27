# AuthzLens

**Authorization-gate analyzer for WordPress plugins — find handlers that look protected but are not.**

AuthzLens is a small, dependency-free static analyzer that focuses on one bug
class: *broken access control caused by a gate that does the wrong thing*.
It understands the WordPress hook surface (`wp_ajax_*`, `wp_ajax_nopriv_*`,
`admin_post_*`, `admin_post_nopriv_*`) and looks at what the handler body
actually checks before it touches state.

```
$ python -m authz_lens scan tests/fixtures/demo-plugin
# demo-plugin: 1 php files, 1 scanned, 6 handlers, 5 findings (0.0s)
[AUTHZ_NO_GATE]        demo.php:15  wp_ajax_demo_delete_logs  -> demo_delete_logs  [subscriber] sinks=$wpdb->query(write)
[AUTHZ_NO_GATE]        demo.php:23  wp_ajax_nopriv_demo_ping -> demo_ping         [public]     sinks=update_option
[AUTHZ_ROLE_CONFUSION] demo.php:34  wp_ajax_demo_reset_token -> (closure)         [subscriber] sinks=delete_option
[AUTHZ_NONCE_ONLY]     demo.php:8   wp_ajax_demo_save_setting-> (closure)         [subscriber] sinks=update_option gates=nonce:check_ajax_referer
[REDIRECT_NO_EXIT]     demo.php:64
```

## The four rules

| Rule | What it means | Why it matters |
|---|---|---|
| `AUTHZ_NO_GATE` | A state-changing AJAX / admin-post handler with **no** capability check and **no** nonce check | Any logged-in user (subscriber) — or anyone at all for `nopriv` — can reach the sink |
| `AUTHZ_NONCE_ONLY` | Handler verifies a nonce (`check_ajax_referer`, `wp_verify_nonce`) but never calls `current_user_can()` | A nonce proves **intent** (request came from the UI), not **permission**. Bug bounty triagers reject these as "nonce-only" |
| `AUTHZ_ROLE_CONFUSION` | `current_user_can('subscriber')` / `user_can($user, $role)` — a **role name** passed where a **capability name** is expected (literal or variable derived from `->roles` / a `*role*` helper) | Roles are not capabilities; the check is meaningless or wrong for everyone |
| `REDIRECT_NO_EXIT` | `header('Location: ...')` / `wp_redirect()` / `wp_safe_redirect()` not followed by `exit` / `die` / `return` | Execution continues after the redirect — a classic half-fix pattern (often the second half of an upload / write bug) |

All three AUTHZ rules are reported only when the handler body contains a
recognised **sink** (option/meta update, `$wpdb` write, file write, user/password
change, `exec`, …). Handlers guarded by a capability, or by a *helper function*
that itself calls `current_user_can()` / nonce checks (one level of
indirection), are counted as guarded and not reported.

## Install / use

Zero dependencies, Python ≥ 3.10.

```bash
# one plugin
python -m authz_lens scan /path/to/plugin
python -m authz_lens scan /path/to/plugin --json out.json --limit 100

# a whole directory of plugins (parallel)
python -m authz_lens corpus /path/to/plugins --jobs 12 \
    --json corpus_summary.json --jsonl corpus_findings.jsonl

# tests
python -m unittest discover -s tests -v
```

Vendored code (`vendor/`, `node_modules/`, Freemius) is skipped by default so
that library code doesn't drown out plugin-specific findings.

## How it works

1. **Tokenizer** (`tokenizer.py`) — a ~200-line PHP lexer (strings, heredoc,
   comments, variables, operators); HTML outside `<?php … ?>` is dropped.
2. **Hook parser** — finds `add_action('wp_ajax_*' | 'wp_ajax_nopriv_*' |
   'admin_post_*' | 'admin_post_nopriv_*', cb)` and resolves `cb` as a
   function name, `array($this, 'method')` / `[$this, 'method']`, or a
   closure (including `use (...)` and arrow functions).
3. **Body scanner** — brace-matched bodies; extracts gates
   (`current_user_can`, `user_can`, `is_super_admin`, `is_user_logged_in`,
   nonce checks, guard helpers) and sinks (options, meta, `$wpdb`, files,
   users, exec).
4. **Verdict** — capability → guarded; else role confusion → `AUTHZ_ROLE_CONFUSION`;
   else nonce → `AUTHZ_NONCE_ONLY`; else `AUTHZ_NO_GATE`.
5. **Redirect rule** scans every tokenized file for redirect calls whose next
   statement is not `exit`/`die`/`return`.

## Validation

* `tests/` — synthetic fixture covering all four rules plus two guarded
  handlers (direct capability and via a helper): 6/6 pass.
* Real-world check — `gsheetconnector-ninja-forms 3.0.1` (WordPress plugin,
  reported to Patchstack on 2026-12-27 for missing authorization in
  8+ AJAX handlers): AuthzLens reports `AUTHZ_NONCE_ONLY` on exactly those
  handlers — `deactivate_nj_integation`, `nj_clear_error_logs`,
  `nf_save_uninstall_settings`, `nf_dismiss_notice`, `nf_snooze_notice`,
  `set_upgrade_notification_interval`, `close_upgrade_notification_interval`,
  `njform_gs_set_auth_expired_adds_interval` — with no configuration.
* Corpus measurement — 6,245 WordPress plugins / 509,955 PHP files (vendored
  code excluded): 40,892 registered AJAX / admin-post handlers, of which 9,214
  were guarded by a capability. Findings: `AUTHZ_NONCE_ONLY` 3,763 in 942
  plugins (15.1%), `AUTHZ_NO_GATE` 1,225 in 403 plugins (6.5%),
  `AUTHZ_ROLE_CONFUSION` 135 in 39 plugins (0.6%), `REDIRECT_NO_EXIT` 3,427 in
  1,167 plugins. Full numbers and methodology in [`docs/study.md`](docs/study.md);
  raw output in `data/corpus_findings.jsonl`.

## Limitations (read before believing a hit)

* Token-level, **no data-flow / taint analysis**. A sink inside an unreachable
  branch still counts.
* Capability checks done through custom abstractions (custom role plugins,
  middleware, `if (is_admin())` assumptions) may be missed → false positives.
* `AUTHZ_NONCE_ONLY` is by design broad: many hits are real but low severity
  ("settings change"), which is exactly why triagers refuse them — use the
  sink list to triage.
* `REDIRECT_NO_EXIT` flags any redirect not followed by exit/die/return,
  including harmless cases where the function simply ends.
* Every finding needs a human to confirm exploitability.

## License

MIT © 2026 CT-BUlE-PYFER