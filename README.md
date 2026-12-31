# Crimson Captcha

**Completeness and correctness testing of anti-automation controls, for authorised assessments.**

![Crimson Captcha](https://img.shields.io/badge/version-0.1.1--beta-red)
![ZAP](https://img.shields.io/badge/ZAP-2.17.0%2B-blue)
![License](https://img.shields.io/badge/license-Apache%202.0-green)

---

## Overview

CAPTCHAs, challenges, honeypots and time-traps fail in two different ways. The obvious
way is being solvable. The interesting way — the one Crimson Captcha targets — is being
**incomplete or incorrect**: the widget renders on the login form, but the API endpoint
two paths over never checks the token. The honeypot field is present in the HTML but the
server ignores it. The token is verified on first use and accepted again an hour later.
The challenge guards the login branch but not the password-reset branch of the same
action.

Crimson Captcha is a ZAP add-on that fingerprints which anti-automation control guards
each form you browse, then probes whether the server actually enforces it. It does this
without ever solving a challenge: it removes the token, empties it, replaces it with
random garbage shaped like the vendor's format, or replays a token your own browser
already produced, and compares the server's response fingerprint against the known
happy and blocked baselines for that form.

**An HTTP status code is not evidence of what the server did.** A 200 can be a rejection
page; a 302 can be a successful bypass. Crimson Captcha therefore never classifies on
status alone — it fingerprints status class, redirect target class, and a
volatile-masked hash of the response body, then asks which baseline the test response
matches.

### Scope

This is an enforcement-verification tool for **authorised testing only**:

- **No solving, ever.** There is no OCR, no solver service, no challenge completion
  code path. Replay/cross-context/stale tests use only tokens the tester's own browser
  produced while browsing through ZAP.
- **Volume-capped by construction.** A per-action request cap (default 15) is enforced
  before every send, so a test run can never degrade into a brute-force attempt.
- Run it only against targets you are contracted to test.

---

## Use Cases

### Verification gaps

The form posts `g-recaptcha-response` but the endpoint accepts the request with the
field removed entirely (client-side-only enforcement), or with a random base64 blob in
place of a real token (no server-side verification). Both are High findings; the
absent-token case additionally defines the blocked baseline used by every other test.

### Token lifecycle gaps

A token your browser submitted minutes ago is accepted verbatim a second time
(`TOKEN_REUSE_ACCEPTED`), a token captured on a different form/action of the same site
is accepted (`CONTEXT_BINDING_GAP`), or a token older than the configured stale
threshold still passes (`STALE_TOKEN_ACCEPTED`).

### Branch completeness

With the token absent, the same action is probed with an identity value that looks
registered versus one that looks random. If the responses diverge, the challenge is not
the only thing standing between an attacker and user enumeration — a branch gap.

### Decorative honeypots and time-traps

Hidden fields with honeypot-shaped names (empty hidden `email`, CSS-hidden `website`)
and epoch-valued timing fields are detected structurally. The engine submits the form
with the honeypot filled — a correct control must reject it; anything else is a
`DECORATIVE_HONEYPOT` finding (Low, high confidence).

### Test-key deployments

Forms shipped with vendor-documented always-pass site keys (reCAPTCHA
`6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI`, Turnstile `1x00000000000000000000AA`,
hCaptcha `10000000-ffff-ffff-ffff-000000000001`) are flagged passively the moment you
browse them — a common leftover from staging deployments.

---

## Features

### Passive control detection (scan rule 60300)

- Data-driven vendor catalog (`detections.json`) with 27 definitions covering reCAPTCHA
  v2/v3/Enterprise, hCaptcha, Cloudflare Turnstile, Friendly Captcha, ALTCHA, mCaptcha,
  Cap.js, Prosopo (proof-of-work), AWS WAF, GeeTest v3/v4, Cloudflare managed challenge,
  DataDome, Arkose Labs/FunCaptcha, HUMAN/PerimeterX, Akamai Bot Manager, Imperva/Incapsula,
  Yandex SmartCaptcha, self-hosted image CAPTCHAs, arithmetic challenges, Anubis/Kasada
  (report-only) and behavioural fingerprinting (report-only)
- JavaScript responses are scanned too: SPA bundles that configure widgets in script
  (`turnstile.render(el, {sitekey: ...})`, `grecaptcha.render`, `hcaptcha.render`)
  are fingerprinted and their site keys extracted
- Header- and cookie-borne tokens: endpoints whose challenge token travels in a request
  header (e.g. AWS WAF `x-aws-waf-token`) or cookie (e.g. `aws-waf-token`, clearance
  cookies) are catalogued from response `Set-Cookie`/request headers/cookies, and the engine
  removes/mutates the header or cookie the same way it does body fields, preserving every
  other header/cookie.
- Structural honeypot and time-trap heuristics independent of any vendor: hidden/empty
  fields, CSS/ARIA-hidden inputs, hidden ancestors, textarea/select honeypots and
  epoch-valued timing fields (including CSS-hidden traps)
- Every browsed form is catalogued silently in the Crimson Captcha panel; only
  always-pass test-key deployments raise a passive alert (Medium)
- Optional scope-only cataloguing: restrict passive detection to in-scope targets
- Vendor drift handled as data: point the options panel at your own `detections.json`
  and same-id entries replace the bundled definitions

### Enforcement test engine

- Token variants: `ABSENT`, `EMPTY`, `GARBAGE` (vendor-shaped random values),
  `REPLAY`, `CROSS_CONTEXT`, `CROSS_SESSION`, `STALE`, plus token-family corruption — applied to the token family (e.g. GeeTest's
  challenge/validate/seccode triple or v4 quadruple), request header and/or cookie,
  whichever carries the token; multiple carriers are mutated together and mutations fail
  closed when a carrier cannot be changed
- CSRF refresh: when the captured template carries anti-CSRF fields
  (`csrf_token`, `authenticity_token`, ...), the form page is re-fetched first and
  fresh values substituted, so probes exercise the challenge layer instead of dying
  at the CSRF layer with a stale-token false negative
- Probe pacing: a configurable inter-probe delay (default 200 ms) keeps runs quiet
  against rate limiters and WAFs; rate-limited responses (429/503) stop remaining probes by default (`stopOnRateLimit`)
- Run-level safety: per-run/per-host request budgets, per-host cooldown after throttles/WAF
  challenges, optional scope-only runs, dry-run planning, and host allow/deny policy
- Auth-loss aware: 401/407 or redirects to login/session pages yield `INCONCLUSIVE` instead of
  comparing against stale baselines; baseline provenance (auto/manual) is persisted
- Edge-session vendors (AWS WAF `aws-waf-token`, Cloudflare clearance, etc.) are marked
  multi-use, so replay/stale/cross-context probes are skipped as expected behaviour
- Branch probes: known-identity absent-token baseline vs random-identity under absent token (no duplicate request)
- Alternate-verb probe: the POST action re-sent as a GET with the same parameters and
  no token — detects verification that lives only in the primary verb handler
- Honeypot correctness probe for structurally detected honeypots, and a separate
expired-time-trap probe for time-trap fields
- Token-family integrity probe: corrupts one member of a multi-field token tuple while replaying
  the rest to catch partial tuple validation (e.g. GeeTest)
- Text-only multipart form mutation (file uploads fail closed) and nested-JSON/GraphQL-style
  variable paths
- Verdicts from normalised response fingerprints: volatile values (CSRF tokens,
  timestamps, nonces, long token runs) are masked before comparison
- Rate-limit/WAF-challenge aware: 429/503 or a 403 edge challenge (`cf-mitigated: challenge`)
  is never adopted as a baseline and yields an inconclusive verdict instead of a false "enforced"
- AttackStrength scaling in the active rule: LOW = absent+garbage, MEDIUM adds
  empty+branch+verb, HIGH/INSANE adds all captured-token tests

### ZAP Automation Framework

When the ZAP Automation Framework add-on is installed, Crimson Captcha registers job type
`crimsoncaptcha` (optional dependency; loaded automatically when available):

```yaml
jobs:
  - type: crimsoncaptcha
    parameters:
      preset: FULL              # QUICK | TOKEN_LIFECYCLE | FULL
      inScopeOnly: true         # default true
      requireHappyBaseline: true # default true; skip controls without a captured baseline
      # key: "POST|https://example.com/login"  # optional single control
      # host: "example.com"                    # optional host filter
      dryRun: false
```

A plan that uses only spider jobs has no proxy baseline, so the default
`requireHappyBaseline: true` tests nothing. The job is also absent when the automation add-on jar
is not available at build time.

The job exposes `crimsonCaptchaData` job result data and supports Automation Framework alert
tests (e.g. `type: alert`, `scanRuleId: 60310`) so CI plans can gate on Crimson Captcha findings.

### ZAP API (automation)

The add-on registers a `crimsoncaptcha` API implementor backed by the same headless testing
service as the work panel:

- Actions: `test` (optional `key`, `preset`, `dryRun`), `testHost` (`host`, optional `preset`,
  `dryRun`), `testInScope`, `cancel`, `setBaseline` (`historyId`), `setTriage` (`key`, `status`,
  optional `note`). API runs require in-scope targets and enforce the shared per-run/per-host
  request budgets and host cooldown.
- Views: `catalog`, `outcomes` (optional `key`), `status`, `config`, `export` (schema v2 redacted
  evidence JSON), `exportState` (portable run bundle); action `importState` (`state` JSON).
- Presets: `QUICK`, `TOKEN_LIFECYCLE`, `FULL`.

### Triggering

- **Work panel**: browse with ZAP as proxy → forms appear in the catalog →
  *Test Selected* (multi-select supported) / *Test Host* / *Test All* / *Test In Scope* with
  host filter, dry-run toggle and Retest controls with findings on a background thread, with filter and
  *Only with findings* toggles, per-record stored outcomes, live per-probe updates,
  Summary/Request/Response/Diff tabs, a progress bar, request-budget confirmation and an
  interrupting *Stop* button
- **Right-click menu**: History messages that map to a catalogued form, carry a
  detected token field, or are the form page a record was catalogued from — the menu
  item is enabled only for testable messages
- **Active-scan rule 60310**: "Crimson Captcha Enforcement Verification" for scanner
  policies
- JSON export of the catalog and outcomes (schema v2: run/config metadata, baseline history and
  token provenance, redacted request/response headers and bodies, triage state, labels, notes,
  retest summaries) for report evidence
- **Mode aware**: in Safe mode no probe is ever sent; in Protected mode only in-scope
  targets are probed

### Findings

Passive rule `60300` raises the test-key finding (`alertRef 60300-test-key`). Active enforcement
findings are raised under registered plugin `60310` with a per-type alert reference
(`60310-<type>`), both from the work panel and from the active-scan rule.

| Finding | Risk | Alert ref | Meaning |
|---|---|---|---|
| Test-key deployment | Medium | `60300-test-key` | Vendor always-pass site key in production form |
| Client-only enforcement | High | `60310-client-only-enforcement` | Token removed, request still processed as happy path |
| Verification gap | High | `60310-verification-gap` | Garbage/empty token accepted |
| Token reuse accepted | Medium | `60310-token-reuse-accepted` | Already-used token accepted again |
| Context binding gap | Medium | `60310-context-binding-gap` | Token from a different form accepted |
| Stale token accepted | Medium | `60310-stale-token-accepted` | Old token still passes |
| Branch gap | Medium | `60310-branch-gap` | Identity branches diverge without a token |
| Decorative honeypot | Low | `60310-decorative-honeypot` | Filled honeypot does not block submission |
| Decorative time trap | Low | `60310-decorative-time-trap` | Expired time-trap value does not block submission |
| Verb guard gap | High | `60310-verb-guard-gap` | POST action unguarded when re-sent as GET |

A response that shows the submitted form again is not adopted automatically. Set the
baseline by hand if that page means success.

The add-on raises each alert one time in a session. It raises the alert again after you delete
it, or in a new session. Browse the page or run the test again.

To remove an old finding, set its triage status to `FIXED` (API `setTriage`). Then test the
control again. The finding stays if the test confirms it or gets no usable reply. A 5xx reply
is not usable. A 403 reply is usable only if it names the control, for example `CAPTCHA`. These
replies also keep a finding that does not have the status `FIXED`. A confirmed finding changes
the status from `FIXED` to `OPEN`.

The cross-context test replays the newest captured token of another form on the same host. The
finding belongs to the form that accepts the token.

A manual baseline takes the cookies and CSRF values of your later submits. A redirect to a login
page does not change them, unless the baseline has the same redirect.

The automatic state file omits credentials. After a restart, submit such a form again. Old
session files keep their data. Only empty files and old captured tokens are removed.

Without a captured happy-path baseline, a possible bypass is reported as a verdict with an
explanatory note and is **not** raised as a confirmed High finding. Form submissions whose
response looks like an error/challenge page are not adopted as the happy baseline, and tokens
are only captured from successful submissions. Multipart/unsupported request bodies are skipped
instead of sending unmutated probes.

---

## Installation

### Manual Installation

1. Download the latest `.zap` file from [Releases](https://github.com/crimsonwall/crimsoncaptcha/releases)
2. In ZAP, load it via **File > Load Add-on File...** (or **Tools > Manage Add-ons**, then **Load Add-on from File**)
3. Select the downloaded file

---

## Building From Source

### Requirements

- Java 17 or higher
- Gradle 8.13+ (included via Gradle Wrapper)

### Build Instructions

```bash
git clone https://github.com/crimsonwall/crimsoncaptcha.git
cd crimsoncaptcha
./gradlew build
```

The output file `crimsoncaptcha-beta-0.1.0.zap` is located in `build/zapAddOn/bin/`.

The test suite includes engine integration tests that run the full probe pipeline
against an in-process HTTP fixture modelling each enforcement shape (correctly
enforced, client-only, presence-only verification, rate-limited, unguarded alternate
verb, session-bound CSRF refresh, multipart skip, no-baseline handling, reusable token,
branch gap, GeeTest token family, time-trap and honeypot), plus unit tests for request
mutation (duplicate keys, nested JSON), response comparison, parsing and detection.
CI runs `spotlessCheck test build`.

### Additional Build Options

```bash
./gradlew clean build     # Clean build
./gradlew build -x test    # Skip tests
./gradlew installZapAddOn  # Install to local ZAP instance
```

---

## Configuration

Access via **Tools → Options → Crimson Captcha**:

- Enable/disable each test variant (absent, empty, garbage, replay, cross-context,
  stale, branch, honeypot, alternate verb)
- Passive scanner toggle, plus scope-only cataloguing
- Max requests per action (1–100, default 15)
- Delay between requests (pacing, 0–5000 ms, default 200)
- Token stale threshold in seconds (default 120)
- Max captured tokens per form (1–10, default 3)
- Stop remaining probes after a rate-limited response (default on)
- Identity-field regex for branch probes (default `(?i)(user|email|login|account|phone|msisdn)`)
- Extra body strip regexes for response normalisation (validated on Save)
- Custom `detections.json` path (vendor drift) with reload/validate and warning feedback

Configuration is persisted to `~/.zap/crimsoncaptcha/config.xml` and mirrored into the ZAP
global config as `crimsoncaptcha.*` via the native options parameter (so `-config`,
API options and ZAP options export see the same settings). Options are validated atomically
before being applied; reset-to-defaults is available in the panel. Add-on help
is available from ZAP's Help system.

---

## Workflow

1. **Browse** the target through ZAP as you normally would. Forms with anti-automation
   controls appear in the Crimson Captcha panel as you visit them; tokens your browser
   submits are captured (bounded, deduplicated) for later replay tests.
2. **Test** a single form, a whole host, or the message under the cursor. Each test
   sends at most `maxRequestsPerAction` requests and records an outcome with the
   response diff.
3. **Review** outcomes in the lower pane: verdict, status, and the masked-body diff
   against the absent-token baseline. Findings are raised as ZAP alerts with evidence.
4. **Export** the catalog and outcomes as JSON for your report.

---

## Contributing

Bug reports and feature requests are welcome via the [issue tracker](https://github.com/crimsonwall/crimsoncaptcha/issues). Pull requests are accepted.

---

## License

Apache License 2.0 © 2026 [Crimson Wall](https://crimsonwall.com)

---

## Author

Renico Koen / [Crimson Wall](https://crimsonwall.com)
