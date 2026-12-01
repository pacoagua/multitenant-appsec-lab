# multitenant-appsec-lab

> [!WARNING]
> **Intentionally vulnerable.** This repository contains planted security flaws for learning and demonstrating an AppSec pipeline. The "secret" is a fake value that never protected anything. Run it locally only, and don't deploy it.

A small multi-tenant Spring Boot REST API with four deliberately planted vulnerabilities, a GitHub Actions security pipeline that catches them, and one pull request per fix. The point isn't the flaws. It's an honest look at **what each tool catches, what it misses, and why**.

| | |
|---|---|
| **App** | Java 21, Spring Boot 3.5, JdbcTemplate, H2 in-memory DB |
| **Tenants** | `acme`, `globex`, `initech`, identified by an `X-API-Key` header |
| **SAST** | Semgrep CE, `p/owasp-top-ten` + a custom tenant-isolation rule → SARIF → GitHub code scanning |
| **Secrets** | gitleaks over the **full git history** → SARIF → code scanning |
| **SCA** | Dependabot alerts + security updates, `actions/dependency-review-action` on PRs |
| **Gate** | Any **High or Critical** finding fails the build |

---

## The planted flaws

All four were committed in the initial commit (`0b776ab`) and each is fixed in its own PR.

| ID | Flaw | Where | Class | Fix PR |
|---|---|---|---|---|
| VULN-1 | SQL injection in invoice search | `InvoiceRepository.searchByCustomer` | CWE-89 · A03:2021 | [#3](../../pull/3) |
| VULN-2 | IDOR: invoice lookup by id without a tenant check | `InvoiceRepository.findById` | CWE-639 · A01:2021 · API1:2023 | [#4](../../pull/4) |
| VULN-3 | Hardcoded HMAC signing secret | `ShareLinkSigner` | CWE-798 · A07:2021 | [#5](../../pull/5) |
| VULN-4 | `log4j-core` 2.14.1 (Log4Shell) | `pom.xml` | A06:2021 | [#6](../../pull/6) |

[#7](../../pull/7) is a **demo PR that's never merged**. It adds Text4Shell-vulnerable `commons-text` 1.9 to show dependency review blocking a PR.

### Reproducing them (before the fixes)

```bash
mvn spring-boot:run          # or: docker run --rm -p 8080:8080 -v "$PWD":/src -w /src maven:3.9-eclipse-temurin-21 mvn spring-boot:run

# VULN-2 IDOR: acme reads globex's invoice
curl -H 'X-API-Key: acme-dev-key' localhost:8080/api/invoices/3

# VULN-1 SQLi: acme's search returns all three tenants' invoices
curl -G -H 'X-API-Key: acme-dev-key' --data-urlencode "customer=x' OR 1=1 --" \
  localhost:8080/api/invoices/search
```

After PR #5 the app needs a signing key: `export SHARE_LINK_SECRET="$(openssl rand -hex 32)"`.

### API

| Method | Path | Notes |
|---|---|---|
| GET | `/api/invoices` | Caller's invoices |
| GET | `/api/invoices/{id}` | One invoice (VULN-2) |
| GET | `/api/invoices/search?customer=` | Substring search (VULN-1) |
| GET | `/api/invoices/{id}/share-link` | HMAC-signed public link (VULN-3) |

Demo keys: `acme-dev-key`, `globex-dev-key`, `initech-dev-key`.

---

## The pipeline

[`.github/workflows/security.yml`](.github/workflows/security.yml) runs on every push to `main`, every PR, weekly, and on demand.

| Job | `push` to main / schedule | `pull_request` |
|---|---|---|
| **Build & test** | `mvn verify` (unit + regression tests, enforcer rules) | same |
| **SAST (Semgrep)** | Full scan → SARIF upload → **fail on High+** | Full scan uploaded for code scanning, but the gate is a **diff-aware** scan (`--baseline-commit`) that fails only on findings the PR *introduces* |
| **Secrets (gitleaks)** | **Every commit in history** (`--log-opts=--all`) → SARIF upload → fail on any secret | Only the PR's commits (`base..head`) |
| **Dependency review** | n/a | Fails if the PR adds a dependency with a **High+** advisory |
| **Dependabot** | Alerts + automatic security-update PRs; weekly version updates with a 7-day cooldown | n/a |

### Design decisions

- **One severity policy for both the UI and the gate.** Semgrep emits ERROR/WARNING/INFO, gitleaks emits no level at all, and GitHub code scanning only shows Critical/High/Medium/Low when a rule has a numeric `security-severity`. [`sarif_gate.py`](.github/scripts/sarif_gate.py) writes that score into the SARIF and fails on ≥ 7.0, so "High" means the same thing in the Security tab as it does in CI.
- **Severity is a policy, not a vendor default.** Semgrep ships its Spring SQLi rule as *WARNING / medium impact*. In a multi-tenant SaaS, SQL injection means cross-tenant data exposure, so the gate raises CWE-89, CWE-78, CWE-502, CWE-639, CWE-798 and CWE-918 to High. Without this, VULN-1 would have passed a "fail on High" gate.
- **Diff-aware gating on PRs, full gating on main.** Pre-existing debt shouldn't block unrelated PRs, or a fix PR couldn't merge while other flaws are still open. `main` still goes red until every High is gone, and code scanning always shows the full picture.
- **Full history for secrets, PR range on PRs.** A secret deleted in a later commit is still leaked. The weekly and `main` scans cover all history, while PR scans stay fast and only judge what the PR adds.
- **Supply chain hygiene for the pipeline itself.** Every action is pinned to a full commit SHA (Dependabot keeps them current), the gitleaks binary is checksum-verified, checkouts don't persist credentials, and each job gets least-privilege `permissions`.

---

## The custom Semgrep rule

[`.semgrep/rules/tenant-filter.yaml`](.semgrep/rules/tenant-filter.yaml) encodes the core invariant of this service: **every query against a tenant-scoped table must filter on `tenant_id`.**

```yaml
patterns:
  - pattern-either:
      - pattern: (org.springframework.jdbc.core.JdbcTemplate $DB).$METHOD("$SQL", ...)
      - pattern: (org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate $DB).$METHOD("$SQL", ...)
  - metavariable-regex:
      metavariable: $METHOD
      regex: ^(query|queryForObject|queryForList|queryForMap|queryForRowSet|queryForStream|update|batchUpdate)$
  - metavariable-regex:
      metavariable: $SQL
      regex: (?is)^\s*(?=.*\b(?:from|update|join)\s+(?:invoices)\b)(?!.*\bwhere\b.*\btenant_id\s*=)(?:select|update|delete)\b
```

In plain terms: on a `JdbcTemplate` call, a SQL literal that touches `invoices`, is a SELECT/UPDATE/DELETE, and has no `tenant_id = …` after `WHERE` is flagged. Selecting the `tenant_id` *column* doesn't count. VULN-2 did exactly that.

The rule is tested like code. [`tenant-filter.java`](.semgrep/rules/tenant-filter.java) holds `// ruleid:` and `// ok:` cases (joins, named parameters, UPDATE/DELETE, global tables, INSERTs, non-JdbcTemplate clients), and CI runs `semgrep --test` before scanning.

**Known limitations.** These are worth stating, because a custom rule is a heuristic, not a proof.

- It only reads **SQL string literals**. Dynamic SQL built from variables or `StringBuilder` is invisible to it (it's left to the injection rules).
- `WHERE id = ? OR tenant_id = ?` passes, even though the `OR` defeats the filter.
- It doesn't know whether the bound value is the *caller's* tenant or something attacker-controlled.
- Tenant-scoped tables are a hardcoded list (`invoices`) and must be updated as the schema grows.
- It covers JdbcTemplate only, not JPA/Hibernate, MyBatis or jOOQ.

The stronger fix is architectural: Postgres row-level security, or a repository layer that makes an unscoped query impossible to write. The Semgrep rule is a guardrail on top of that, not a replacement for it.

---

## What each tool catches and misses

Results from scanning this repo, not from marketing pages.

| | Semgrep `p/owasp-top-ten` | Custom tenant rule | gitleaks | Dependabot alerts | dependency-review |
|---|---|---|---|---|---|
| VULN-1 SQLi | ⚠️ **Caught as WARNING** (audit rule); blocks only because the gate raises CWE-89 | n/a (dynamic SQL) | — | — | — |
| VULN-2 IDOR | ❌ **Missed** | ✅ **Caught** | — | — | — |
| VULN-3 secret | ❌ Missed | — | ✅ Caught (`generic-api-key`), including after deletion, via history | — | — |
| VULN-4 Log4j | ❌ Not its job (SAST ≠ SCA) | — | — | ✅ 8 alerts as soon as the repo was created | ❌ **Silent**: it was already on `main` |
| New vuln dep in a PR (#7) | — | — | — | ✅ (after merge) | ✅ **Blocks the PR** |

### Semgrep (SAST)

**Catches:** syntactic and intra-file dataflow patterns, such as string-built SQL, dangerous APIs, weak crypto and misconfigurations. Rulesets also cover CI/CD config: on the first run it flagged our own `dependabot.yml` for missing a `cooldown` (fixed in `main`).

**Misses:**
- **Authorization logic.** Nothing in a generic ruleset knows what a tenant is, so IDOR/BOLA (the #1 API risk) is invisible without custom rules.
- **Cross-file taint (Community Edition).** The `@RequestParam` source is in the controller and the sink is in the repository, so the high-confidence `tainted-sql-string` rule (ERROR) didn't fire. Only the lower-confidence `spring-sqli` audit rule (WARNING) did. With the same code in a single file, `tainted-sql-string` fires as ERROR. Clean layering made the finding *weaker*. Semgrep's paid Pro engine does cross-file analysis, and CodeQL does too.
- **Hardcoded secrets** in this form (that's what gitleaks is for), and **vulnerable dependencies** (that's Semgrep Supply Chain, a separate product).
- **Severity calibration.** Vendor severity reflects generic likelihood, not your threat model.

### gitleaks (secrets)

**Catches:** high-entropy strings near words like `secret`/`key`/`token`, plus 200+ provider-specific formats (AWS, GitHub, Stripe…), **anywhere in history**. After PR #5 deleted the secret, the full-history scan still failed until the finding was triaged by fingerprint, which is the right behavior.

**Misses:**
- **Anything its heuristics filter out.** During setup the fake key was first written as `lab_live_Zr8Q…`, and gitleaks **didn't detect it**. The generic rule discards candidates containing a stopword, and `lab` is one. Removing the prefix made it detectable. Real secrets with unlucky substrings get the same treatment.
- Low-entropy or structured secrets (`password=Summer2024!`, the demo API keys in `data.sql`), secrets split across lines or concatenated, and secrets in binary files.
- **It can't un-leak anything.** Detection after push means the secret is already public. The fix is rotation; a `.gitleaksignore` entry is only bookkeeping. Pre-commit hooks and GitHub push protection catch it before it lands.

### Dependabot (SCA alerts + security updates)

**Catches:** known CVEs/GHSAs in the dependency graph, including what's already on the default branch, and it opens upgrade PRs automatically (#1 and #2 bumped `log4j-core`).

**Misses:**
- **Reachability.** It flagged Log4j as Critical even though, here, `log4j-to-slf4j` outranks `log4j-core` and Log4Shell's lookup code never ran. That's still the right call: one dependency change would have made it live.
- **The better fix.** It proposed upgrades, but the right answer was removal (PR #6), since the app never needed `log4j-core`.
- Zero-days, unpublished advisories, and dependencies the graph can't resolve: vendored jars, shaded dependencies, and (for Maven) transitive dependencies, which static `pom.xml` parsing may not fully resolve without a dependency-submission action.
- **It doesn't fail the build.** Alerts are a dashboard, not a gate.

### dependency-review-action

**Catches:** a PR that **adds or changes** a dependency to a version with a known advisory at or above `fail-on-severity` (#7: Text4Shell).

**Misses:**
- **Everything already on `main`.** It diffs the dependency graph between base and head, so Log4j 2.14.1 never failed a single PR. Pair it with Dependabot alerts (or a scheduled `osv-scanner` run on `main`) for existing debt.
- Only PRs. It doesn't run on direct pushes, and it's only as accurate as the dependency graph, which has the same transitive caveat as above.

### What nothing here catches

Business-logic flaws, broken authentication flows, race conditions, SSRF via config, runtime misconfiguration and anything that only shows up when the app is running. That needs DAST (OWASP ZAP), API-specific testing, threat modeling and code review. Tests are the other half: every fix PR adds a **regression test** that exploits the original bug, so it can't silently come back, and PR #6 adds a Maven Enforcer ban on vulnerable `log4j-core`.

---

## Repository layout

```
.github/
  workflows/security.yml   Pipeline (build, Semgrep, gitleaks, dependency review)
  scripts/sarif_gate.py    Severity normalization + High+ gate for any SARIF
  dependabot.yml           Maven + Actions updates, 7-day cooldown
.semgrep/rules/
  tenant-filter.yaml       Custom rule: data access without a tenant filter
  tenant-filter.java       semgrep --test fixture (true/false positives)
.semgrepignore             Excludes rule fixtures, tests and build output from scans
src/main/java/lab/tenancy/
  tenant/                  API-key → tenant resolution (servlet filter)
  invoice/                 Controller + JdbcTemplate repository
  report/ShareLinkSigner   HMAC share links
```

## Running the scans locally

```bash
# Semgrep (rule tests, then scan)
docker run --rm -v "$PWD":/src -w /src semgrep/semgrep semgrep --test .semgrep/rules
docker run --rm -v "$PWD":/src -w /src semgrep/semgrep \
  semgrep scan --config p/owasp-top-ten --config .semgrep/rules --sarif-output=semgrep.sarif
python3 .github/scripts/sarif_gate.py semgrep.sarif

# gitleaks, full history
docker run --rm -v "$PWD":/repo -w /repo ghcr.io/gitleaks/gitleaks:latest git . --log-opts=--all --redact -v
```

## Ideas for next steps

- CodeQL alongside Semgrep, to compare cross-file taint results on VULN-1
- OWASP ZAP baseline scan against the running app (DAST)
- Postgres row-level security as defense in depth for tenant isolation
- SBOM generation (CycloneDX) + `osv-scanner` on `main` so existing vulnerable dependencies also fail the build
- Branch protection that requires these checks to pass before merging
- gitleaks as a pre-commit hook, so secrets never reach a commit
