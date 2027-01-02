# Changelog

All notable changes to CrimsonCaptcha will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- MCP tools for AI clients. They load only when the ZAP MCP add-on is installed. Results are redacted.
- Test results are published on the ZAP event bus, for example for Crimson Assist.

### Fixed

- The controls and results of a "Save as" copy do not show when you open the original again.
- No test result is published after the add-on unloads.

## [0.1.2] - 2026-12-31

### Changed

- The add-on display name now reads "Crimson Captcha" (a space after "Crimson") everywhere it is shown: menus, tabs, dialogs, help and the options title.

### Fixed

- The options page fits the options window. The test list has one column.
- The quick start and empty catalogue texts show as formatted text, not as HTML source.
- Probes send a correct Content-Length. Probes with a shorter body timed out before.
- Findings from the panel and the API become ZAP alerts. ZAP rejected them before.
- A success page that names a CAPTCHA can be the happy baseline.
- A response that shows the submitted form again is not an automatic baseline. Set it by hand.
- Cleanup keeps old session data. It removes only empty files and old captured tokens.
- The branch test ignores echoed or fixed identity words, throttled replies and login loss.
- A phrase that the happy page also has does not mark a reply as rejected.
- The triage status FIXED plus a new test removes a finding that the test did not confirm.
- The state file omits more credential headers and fields. Such forms need a new capture.
- Edge and multi-use values do not become the token of a proxied form.
- Hidden `*_url`, `*_uri` and `*_verified` fields are not honeypots.
- A manual baseline gets the cookies and CSRF fields of later successful submits.
- A later skip reason replaces an earlier one. Double use needs both replays to clear.
- Site keys keep URL query characters.
- Rejection texts that say reCAPTCHA or hCaptcha are not adopted as a happy baseline.
- The branch test removes an echoed identity that follows a URL or JSON escape.
- A 5xx reply, or a 403 reply that does not name the control, keeps an earlier finding.
- A confirmed finding changes the triage status `FIXED` to `OPEN`.
- A manual baseline also gets new CSRF headers. A login redirect does not change it.
- A submit restores the manual template that the state file did not keep.
- Words such as `author` or `passengers`, and vendor token fields, do not drop a saved template.
- Cleanup does not remove tokens of the session that opens.
- A deleted alert can be raised again in the same session.

## [0.1.1] - 2026-12-30

### Fixed
- The CSRF refresh request no longer sends cookies or Authorization to another scheme, host or
  port. Mode and scope checks apply to the refresh URL.
- The response fingerprint includes the redirect target. A redirect back to the form is
  inconclusive. Capture happy baselines again for forms that redirect.
- A response that only differs from the happy baseline is inconclusive, not "blocked".
- Challenge and failure words count only in visible text. A manual baseline is never discarded.
- The active scan rule does not follow redirects, obeys Stop and attaches the probe message.
- GET parameters are no longer encoded two times.
- Page-level scripts no longer change a real form record.
- Edge cookies alone no longer create records. The catalogue has a size limit.
- The panel obeys "only test in-scope controls".
- Incomplete and dry runs keep earlier findings and results.
- An echoed identity no longer raises a branch gap.
- Evidence export masks passwords and other form secrets.
- The image CAPTCHA patterns can no longer hang the passive scanner.
- A proxied submission updates the template only after success, and keeps a manual baseline.
- Session state is saved for the correct session and is not reloaded after a session save.
- The automatic state file omits cookies, Authorization and passwords. Submit such a form again
  after a restart before you test it.
- Scanned text is not rendered as HTML in the tables.
- Fewer false honeypot and `cap.js` detections. Query-only form actions resolve correctly.
- Test-key alerts are raised one time for each host and key. Cross-context tests use only tokens
  from the same host. Catalogue reload reaches the testing service.

### Added (P1 progress — JSON token patterns, host filter)
- Vendor `responseJsonTokenPatterns` for API/SPA JSON token field names, wired into token-field
  matching and ad-hoc JSON request detection; schema tests added.
- Panel Host filter combo populated from catalogued hosts.

### Added (Automation Framework alert tests)
- AF job supports native alert tests via `crimsonCaptchaData` job result data populated from
  catalogued findings (plugin 60310, per-type alertRef); metadata test asserts support.

### Added (P1 progress — double-use, edge headers)
- Double-use token replay probe (`TOKEN_DOUBLE_USE`) sends the captured token twice in a row and
  confirms repeat acceptance; Options/config toggle, TOKEN_LIFECYCLE preset, fixture assertion.
- Passive scanner catalogues Cloudflare `cf-mitigated: challenge` and AWS WAF
  `x-amzn-waf-action` edge challenge responses as report-only records.

### Added (P1 progress — cross-session tokens, baseline history UI)
- Cross-session token probe: current-session tokens are archived on session change into a
  previous-session pool; new `TOKEN_CROSS_SESSION` probe/`CROSS_SESSION_TOKEN_ACCEPTED` finding
  (Options/config toggle, TOKEN_LIFECYCLE preset) plus TokenStore and fixture tests.
- Panel **Baseline history** dialog showing captured baseline snapshots and provenance.

### Added (P1 progress — schema, baseline history, retest delta)
- Explicit `tokenFamilies` and optional `tokenRegex` schema fields in vendor definitions, used by
  the engine's family mutation; GeeTest v3/v4 families and hCaptcha regex added.
- Bounded baseline history (`BaselineSnapshot`) persisted/exported alongside current baseline
  provenance.
- Retest delta in `RunSummary`/panel banner/API status: new vs resolved findings across runs.

### Added (P1 progress — portable state bundle, probe editor)
- Portable run-bundle API: view `exportState` and action `importState` backed by
  `SessionStateStore.toJson/parse` and extension `exportStateJson`/`importStateJson` (replaces
  catalogue, tokens and outcomes; restores panel results).
- Panel **Probes...** dialog for per-run probe selection overriding the preset until changed.

### Added (P1/P2 progress — schema, diff, coverage)
- Type-preserving JSON scalar mutation; `VendorDefinition.probeMode` metadata (API catalog view
  includes it); previous run summary/findings retained for retest diff and persisted/exported.
- API view `export` returning schema v2 redacted evidence JSON.
- JaCoCo coverage reporting wired into `test`/build and CI artifact upload across Java 17/21.

### Added (P1 progress — mixed controls, triage, vendor caveats)
- Honeypot/time-trap probes on token-guarded forms replay the latest captured token across
  body/header/cookie carriers instead of skipping (CAPTCHA+honeypot fixture test).
- Triage state/note on catalogued controls (`TriageStatus`), persisted/exported and settable via
  API action `setTriage`; catalog view includes triage fields.
- Turnstile replay probes skip tokens younger than the 5s redemption convergence window; fixture
  test added.

### Added (P1 progress — UI/transport/detection)
- Vendor `iframePatterns` schema + passive iframe-based fingerprinting for reCAPTCHA, hCaptcha,
  Turnstile and Arkose; GraphQL `variables.*` JSON mutation test; panel Dry run toggle,
  multi-select catalogue batch runs and Retest controls with findings action.

### Added (Automation Framework integration)
- Optional `af/ExtensionCrimsonCaptchaAutomation` + `CrimsonCaptchaAutomationJob` (job type
  `crimsoncaptcha`, order AFTER_EXPLORE) registered with ZAP's Automation Framework when the
  automation add-on is installed: parameters `key`, `host`, `preset`, `inScopeOnly`, `dryRun`,
  `requireHappyBaseline`; runs through `TestingService`, waits/cancels cleanly, reports a summary
  and exposes `JobResultData` key `crimsonCaptchaData`. Build compiles AF classes only when
  `automationAddonJar` exists (default `~/.ZAP/plugin/automation-beta-0.62.0.zap`, override with
  `-PautomationAddonJar=...`) and cleanly omits the extension otherwise. Added helpset manifest
  entry and AF job metadata test.

### Added (P1 progress)
- Token family integrity probe (`TOKEN_FAMILY_CORRUPT` / `TOKEN_FAMILY_GAP`): corrupts one
  sibling field of a multi-field token tuple while replaying the rest; new option checkbox and
  API/config key `test.tokenFamilyCorrupt`; included in TOKEN_LIFECYCLE preset; lax-GeeTest
  fixture test.
- Text-only multipart form mutation in `RequestMutator` (preserves other parts, fails closed on
  file uploads); engine now runs captured multipart templates; unit + integration tests.
- Panel **Test In Scope** action with budget confirmation.

### Added (P0 automation pass — continued)
- ZAP-native `CaptchaOptionsParam` (`AbstractParam`, `addOptionsParamSet`, API options) bridging
  `crimsoncaptcha.*` overrides and exposing settings to `-config`/options export.
- Evidence export schema v2 (`EvidenceExporter`): run/config metadata, baseline provenance,
  token provenance, redacted request/response headers, redacted capped bodies, outcome summaries;
  outcomes retain request/response headers for the Request/Response tabs and session persistence.
- CI build matrix extended to Java 17 and 21; 105 tests passing.

### Added (P0 automation pass)
- Headless `TestingService` shared by the Swing panel and new ZAP API (`crimsoncaptcha`):
  async `test`/`testHost`/`testInScope`/`cancel`/`setBaseline` actions and `catalog`/`outcomes`/
  `status`/`config` views; panel refactored to observe the service with identical outcomes.
- Shared run policy: per-run and per-host request budgets, per-host cooldown breaker after
  429/503/WAF challenge, dry-run planning, host allow/deny lists, optional scope enforcement;
  new config/UI settings (`maxRequestsPerRun`, `maxRequestsPerHost`, `hostCooldownMillis`,
  `requireScopeForRuns`).
- Auth-loss detection (401/407 or redirect to login/session page -> INCONCLUSIVE) and
  same-host-preferred cross-context token selection.
- Baseline provenance (`AUTO`/`MANUAL`, captured timestamp, history id) persisted/exported;
  degenerate challenge/error baselines are ignored by the engine.
- Catalog corrections: hCaptcha Enterprise test keys, Prosopo documented pass/fail keys,
  `multiUseToken` metadata for edge-session vendors (replay/stale/cross-context skipped),
  updated AWS WAF/Cloudflare/Yandex/GeeTest v4 notes, GeeTest v4 `captcha_id` pattern.
- New tests (`RunBudgetTest`, `TestingServiceTest`, `CrimsonCaptchaAPITest`, auth-loss and
  multi-use fixture tests); 96 tests total. See `p0-implementation.md`.

### Added (captcha coverage & testing pass)
- Cookie token carrier support end-to-end: `VendorDefinition.tokenCookiePatterns` /
  `cookieTokenPatterns` in `detections.json`, `DetectionCatalog.matchTokenCookie`, passive
  `Set-Cookie` discovery, request-side cookie discovery, `FormControlRecord.tokenCookie`,
  cookie-preserving `RequestMutator.getCookie/setCookie/removeCookie/cookieNames`, engine
  absent/empty/garbage/replay/cross/stale mutation for cookies (simultaneously with
  header/body carriers), UI token-carrier display/copy/export and session persistence.
- Catalog expanded from 15 to 27 vendors: reCAPTCHA Enterprise, GeeTest v3/v4 split,
  Arkose Labs/FunCaptcha, HUMAN/PerimeterX, Akamai Bot Manager, Imperva/Incapsula,
  Yandex SmartCaptcha, mCaptcha, Cap.js, Prosopo Procaptcha, Anubis and Kasada; AWS WAF
  cookie/header/body carriers, Cloudflare clearance cookies, DataDome cookie/header,
  expanded self-hosted patterns; vendor-aware token-field owner resolution for shared
  compatibility fields (hCaptcha/reCAPTCHA/Enterprise).
- Engine: edge-challenge handling (`403` + `cf-mitigated: challenge`) as inconclusive/
  throttle, Retry-After shown in notes, stop-on-rate-limit false continues while keeping
  verdicts inconclusive; baseline success heuristic extracted to `BaselineHeuristics`.
- Detection heuristics: CSS/ARIA/`hidden` attribute and ancestor-hidden honeypots,
  textarea/select honeypots, CSS-hidden time traps, added `company`/organisation names.
- Tests increased to 87: cookie/header/nested-JSON/GET/GeeTest-v4 integration fixtures,
  edge challenge, exact volume cap, stop-on-rate-limit false, cancellation,
  `BaselineHeuristicsTest`, `ModeGuardTest`, `TestPresetTest`, cookie/JSON-array mutator
  tests, comparator masking/redirect/content-type tests, FormParser honeypot tests,
  `ControlFingerprinterTest`, `CaptchaConfigTest`, expanded `DetectionCatalogTest`
  (schema validation, cookie matching, malformed override warnings, new vendors) and
  token-cookie persistence assertions.

### Fixed
- Fail-closed request mutation: engine checks every token/field mutation and skips
  unsupported bodies (multipart/other) instead of sending unmutated probes and raising
  false High findings.
- Happy baseline and captured tokens are only adopted from successful submissions;
  error/challenge responses no longer corrupt the oracle or replay tests.
- No happy baseline no longer raises confirmed High findings; possible bypasses carry a
  note and verdict only.
- Alert taxonomy: manual findings now use registered active plugin `60310` with per-type
  `alertRef` (passive test-key under `60300`); added CWE-693, references and tags.
- Findings are replaced on each re-test (stale findings removed); skipped runs are
  summarised accurately; alert dedup only records successfully raised alerts.
- CSRF/one-time field refresh preserves cookies/headers and uses the source page URL;
  refreshes CSRF, nonce and time-trap fields.
- GeeTest v3/v4 token families are captured and mutated as coherent tuples with
  deterministic token-field selection; replay tests no longer mix garbage siblings.
- Rate-limited responses (429/503) stop remaining probes by default (`stopOnRateLimit`).
- Branch probe reuses the absent baseline, attaches `BRANCH_GAP` to the single random
  probe outcome, and excludes token/CSRF fields from identity selection.
- Added real expired-time-trap probe and `DECORATIVE_TIME_TRAP` finding; removed the
  false honeypot finding from plain replays.
- Active-scan rule has a proper solution message and real cancellation; every probe
  re-checks ZAP mode and fails closed if the mode cannot be determined.
- RequestMutator preserves duplicate parameters and supports nested JSON object/array
  paths; JSON detection no longer drops array bodies.
- Response comparator masks millisecond epochs and UUIDs, limits over-broad masking,
  includes content type, and resolves relative/cross-host redirects correctly.
- URL normalisation centralised (fragments stripped, IPv6/host parsing fixed); control
  store snapshots are sorted and stable; passive scanner uses deterministic token fields,
  records multipart, associates test-key findings with page records, deduplicates alerts
  and reports catalog override warnings.
- Panel: per-record stored outcomes, live probe updates, progress bar, search filter and
  findings-only toggle, localised labels, severity colouring, tabbed detail
  (Summary/Request/Response/Diff), request-body view, Test All with request-budget
  confirmation, interrupting Stop, token/dedup clearing on Clear, session reset, safe
  listener removal and stable table snapshots; export includes labels/notes/baseline state.
- Options: grouped sections, tooltips, bounded spinners, atomic validation, reset to
  defaults, max tokens and stop-on-rate-limit options, scrollable strip regexes, catalog
  reload/validate with warnings.
- History popup enables for header-token records, shows/selects the panel and logs errors.
- Added add-on help resources, LICENSE (Apache-2.0), CI workflow, spotless hygiene and
  additional engine/mutator tests (52 tests total).
- UI/usability pass: onboarding empty-state card and no-filter hint, probe-description
  column with sortable outcomes, catalogue/outcome context menus for copy actions, cell
  tooltips, Copy tab button, baseline diff explanation, persistent finding counts,
  keyboard shortcuts (Ctrl+F, Esc, F5) and in-panel Help button; see `ui-review.md`.
- Ease-of-use pass: catalogue Baseline column, manual "Use this response as happy baseline"
  history action (sets fingerprint, template, fields and tokens; discards stale outcomes),
  auto-selection of the first catalogued control, direct single-control runs (host/all runs
  keep request-budget confirmation), timestamped export filename and updated help; see
  `ease-of-use-review.md`.
- Second ease-of-use pass: dismissible quick-start banner, inline History baseline picker
  button, per-run Quick / Token lifecycle / Full presets, post-run severity/request summary
  banner with Show Alerts shortcut, per-session persistence of catalogue, tokens and outcomes
  (`SessionStateStore`, restored on reopening the session), saved filter/findings-toggle/
  preset/column-width state, and documentation updates.

## [0.1.0-beta] - 2026-09-16

### Added
- Initial release of CrimsonCaptcha for ZAP
- Passive control detection: fingerprints anti-automation controls on browsed forms
  (reCAPTCHA v2/v3, hCaptcha, Cloudflare Turnstile, Friendly Captcha, ALTCHA, AWS WAF,
  GeeTest, Cloudflare managed challenge, self-hosted image CAPTCHAs, arithmetic
  challenges, honeypots, time-traps, behavioural fingerprinting) into a data-driven
  catalog (`detections.json`) with user-supplied override merge
- Passive alert when a form is deployed with a vendor-documented always-pass test
  site key (e.g. reCAPTCHA `6LeIxAcTAAAAAJcZVRqyHh71UMIEGNQ_MXjiZKhI`,
  Turnstile `1x00000000000000000000AA`)
- Enforcement test engine with state-diff oracle (absent / empty / garbage / replayed /
  cross-context / stale tokens, known-identity vs random-identity branch probes,
  alternate-verb probe, honeypot correctness) — verdicts compare normalised response
  fingerprints (volatile values masked), never raw status codes; rate-limited responses
  (429 / 503+Retry-After) are never adopted as baselines
- Mode guard: no probes in Safe mode; in-scope targets only in Protected mode
- Manual triggering via CrimsonCaptcha work panel (test selected form / host,
  per-test outcomes with response diffs, live progress, Stop button, JSON export) and
  history right-click menu (enabled only for testable messages)
- Active-scan rule "CrimsonCaptcha Enforcement Verification" with AttackStrength-scaled
  variant selection (scanner ID 60310; passive rule ID 60300)
- Token capture from the tester's own proxied browser traffic to power replay,
  cross-context and stale-token tests — no challenge solving of any kind
- Per-action request volume cap (default 15, configurable) enforced before every send
- Options panel: test variant toggles, volume cap, stale threshold, identity-field
  regex, body strip regexes, custom detections catalog path
- Findings: test-key acceptance, client-only enforcement, verification gap, token
  reuse accepted, context binding gap, stale token accepted, branch gap,
  decorative honeypot, verb guard gap
- Vendor catalog: GeeTest v4 field set (captcha_output / lot_number / pass_token /
  gen_time) and DataDome (report-only)
- CSRF token refresh: templates carrying anti-CSRF fields are re-fetched from the form
  page before probing so stale CSRF values cannot mask the challenge layer
- Header-borne token support: challenge tokens carried in request headers (e.g. AWS
  WAF `x-aws-waf-token`) are catalogued and probed like body fields
- JavaScript bundle fingerprinting: site keys are extracted from SPA render calls
  (`turnstile.render`, `grecaptcha.render`, `hcaptcha.render`)
- Probe pacing (configurable inter-probe delay, default 200 ms) and optional
  scope-only passive cataloguing
- Engine integration tests against an in-process HTTP fixture covering each
  enforcement shape (enforced, client-only, presence-only, rate-limited, verb gap,
  CSRF refresh)
