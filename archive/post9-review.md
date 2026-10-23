> **⚠️ 归档材料 — 不再更新**
>
> 外部评审线程的原始记录（13 条质疑 + 4 轮工程师反馈）。
> 其中部分条目**已在 post11 / post12 或更早版本修复**。
> 当前状态以 [`../STATUS.md`](../STATUS.md) 为准。
> 保留原因：推理过程与边界讨论仍有参考价值。

---

# Post9 Follow-ups

Status: recorded from an external model's review of a real scan. These are
hypotheses until the matching JSON report and source evidence are reproduced.
Do not add target-specific routes or static exclusions from this list.

## 1. PEM private-key finding in bundled JavaScript

Reported observation:

- A critical finding for `-----BEGIN RSA PRIVATE KEY-----` in `0.js` was
  attributed to JSEncrypt's `getPrivateKey()` PEM formatting code rather than
  an embedded private key.

Assessment:

- Likely false positive if the match is only a header/footer string or a library
  string-construction routine.
- A length-only rule and a list of known library strings are not sufficient:
  minified library code can be long, while real keys vary in size and format.

Verification and design rule:

- Retain critical severity only for an extractable, contiguous PEM block whose
  payload can be parsed as a private key.
- Downgrade isolated markers and code that constructs PEM output to informational
  evidence with explicit provenance.
- Add a sanitized fixture containing JSEncrypt-style string construction and a
  separate valid PEM fixture before changing the detector.

## 2. Direct endpoint candidates left unprobed

Reported observation:

- The report allegedly contained many `direct_endpoint` candidates but only a
  small number were probed, leaving reachability and authentication state
  unknown.

Assessment:

- Requires report-level reproduction. Candidate count, probe count, global
  budget, soft-404 rejection, already-discovered URLs, method safety, and
  per-kind limits must be separated before calling this a ranking defect.
- Blindly forcing login and captcha paths is not a sound fix. They often need
  cookies, CSRF values, or POST bodies, and a GET probe does not validate their
  availability.

Verification and design rule:

- Record an explicit not-probed reason: budget, unsafe/non-idempotent method,
  already discovered, duplicate identity, or baseline rejection.
- If reproduced, reserve a bounded high-priority quota for safe GET/HEAD
  `direct_endpoint` candidates; keep POST/auth-dependent endpoints as
  evidence unless a safe request shape is available.
- Add a synthetic candidate-budget regression with many direct endpoints and
  low-value variants.

## 3. Missing HTTP methods in static endpoint evidence

Reported observation:

- Many static endpoint evidence records had an empty `method` field.

Assessment:

- Empty method is correct when the source does not specify one.
- Inferring POST from identifiers such as `save*`, `update*`, or `add*`
  is too weak and would make the report less trustworthy.

Verification and design rule:

- Extend extraction only from explicit syntax: axios method calls, axios request
  config, fetch method options, XHR open(), and jQuery method/config forms.
- Keep unresolved calls empty and, if needed, add a confidence/provenance field
  rather than inventing a verb from a function name.
- Add fixtures for explicit and unresolved wrappers before changing extraction.

## 4. Finding noise from vendor code and inline source maps

Reported observation:

- Some findings appeared to be vendor strings or inline source-map artifacts
  rather than directly actionable exposure.

Assessment:

- Inline source maps are extraction inputs, not vulnerability findings by
  themselves.
- A vendor string can be useful fingerprint evidence, but it should not become a
  medium/high severity finding without a concrete exposed value, version match,
  or exploit-relevant behavior.

Verification and design rule:

- Preserve source provenance: first-party JavaScript, vendor JavaScript, inline
  source map, or map source content.
- Downgrade/suppress generic markers originating only from inline maps or
  vendor code; do not hide verified secrets or known vulnerable versions.
- Add separate fixtures for vendor-only strings, inline-map strings, and a real
  first-party exposure.

## Evidence Needed Before Implementation

1. The post9 `report.json` and the matching report HTML.
2. The finding records for the six reported findings, including URL, evidence,
   severity, and detail.
3. The discovery candidate rows showing candidate kind, score, probed state,
   error/reason, method, and response metadata.
4. The relevant excerpt from `0.js`, redacted if it contains a real secret.

## Engineer Feedback Round 2 - Evidence Review

### Cross-origin API

- Confirmed: the bundle defines an external `https://target-7.example/dataViewApi/`
  baseURL and uses it from explicit GET and POST wrappers.
- Policy: detect, annotate, and preserve the external origin as evidence, but do
  not automatically scan or probe it.
- A user-supplied target host is the only default scan scope. Any other host
  found in JavaScript, including internal IPs, is evidence only unless the user
  explicitly adds it as a target or allowlisted follow-up host.

### Lazy chunk endpoint

- Confirmed: the chunk was fetched and indexed, but the endpoint was a complete
  absolute URL literal followed by string concatenation and was missed by the
  extractor.
- This is a real static extraction gap, separate from chunk discovery and
  separate from cross-origin follow-up scanning.
- Future regression should cover:
  `"http://host:port/path?x=" + encodeURIComponent(value)`.

### vConsole

- Confirmed: only a vendor library signature was present; no `new VConsole` or
  `window.VConsole` instantiation was found in business code or chunks.
- Keep as a low-confidence informational fingerprint, not a vulnerability
  finding and not a route-discovery priority.

### Source-map findings

- Corrected count: seven low-severity findings, all vendor library files, with no
  first-party source, validated secret, or external map download evidence.
- Treat this as recurring report noise. Preserve source-map extraction for route
  discovery, but suppress or downgrade generic source-map markers from vendor
  assets.

## Scan Scope Policy

1. The explicit command-line target is the default and only automatic scan
   scope.
2. Absolute URLs, hosts, and private IPs found in JavaScript are recorded as
   evidence and may be shown as external API references.
3. They must not be fetched, probed, crawled, or dynamically scanned
   automatically.
4. Cross-origin follow-up, if ever added, must require an explicit user option
   plus an allowlist and separate per-host budget.
5. Same-origin URL reconstruction remains allowed when supported by source or
   runtime evidence.

## Engineer Feedback Round 3

### 9. Forbidden entry produces an ambiguous empty report

Reported observation:

- The initial entry returned HTTP 403.
- The report contained no endpoints or findings and completed quickly, without
  clearly explaining that the entry was refused.

Assessment:

- This is a real scan-state/reporting defect, not evidence that the target has no
  routes.
- The current seed check treats any page with a status as a discovery seed, but
  a 401/403 entry with no scripts, endpoints, or runtime evidence is not a
  useful application seed.

Design rule:

- Preserve the page and response status in JSON/HTML.
- Add an explicit blocked-entry state or warning with the target status and
  guidance to try an authorized session, a hand-verified variant, or a different
  entry path.
- Do not manufacture sensitive-path findings from a blocked entry.
- Keep the distinction between blocked_entry, no_evidence, and
  scan_completed_with_findings.

### 10. Redirect-loop baseline skips all variants

Reported observation:

- The synthetic baseline request failed with TooManyRedirects.
- Variants such as realLogin.jsp.bak and .old were all marked
  baseline unavailable.

Assessment:

- This is a real discovery-validation limitation. The current implementation
  skips every candidate sharing a failed baseline scope.
- It is correct not to accept candidates as valid without a comparison baseline,
  but the report should distinguish a validation failure from a negative result.

Design rule:

- Retry the synthetic baseline with bounded, non-followed redirects and retain
  status/location metadata.
- When safe, probe candidates with the same no-follow mode and compare redirect
  signatures without claiming a positive endpoint solely from a redirect.
- Record explicit reasons such as redirect_loop_baseline,
  baseline_unavailable, or validated_not_found.
- Add a regression fixture for an application that redirects unknown paths into
  a session/login loop.

### 11. Mounted application context is missing for unprefixed endpoints

Reported observation:

- A script exposed /common/unlockUserCode as an endpoint candidate.
- The root candidate returned 404, while /factoryResource/common/unlockUserCode
  returned 200.

Assessment:

- This is a real composition gap, but leading-slash JavaScript paths must not be
  globally rewritten to the page path. In browser URL semantics, /common/... is
  root-relative and can be a valid root API on another application.
- The current app-mounted composition only occurs when an explicit API prefix is
  linked to the endpoint. A bare endpoint therefore misses a mounted-context
  alternative.

Design rule:

- Preserve the literal root candidate unchanged.
- When the target and the endpoint source asset are both under a non-root
  application mount, generate a separate contextual_endpoint candidate:
  app mount + endpoint.
- Require same-origin source placement evidence and never apply this rule to
  absolute URLs or external origins.
- Rank it below an explicit linked client base but high enough to be probed
  within normal direct-endpoint budgets.
- Promote the contextual form only with runtime confirmation or successful
  validation; do not let one mount context rewrite unrelated endpoint families.
- Add regressions covering both:
  a mounted endpoint that succeeds only under the app context, and a true root
  API that would be incorrectly changed by a blanket prefix rule.

## Engineer Feedback Round 4

### 12. API prefix is not associated with the application mount

Reported observation:

- Hundreds of endpoint candidates were emitted at the host root and returned
  404, while the same suffix under a configured application mount returned a
  redirect/usable response.
- The issue recurs across sites and matches the earlier mounted-context case.

Assessment:

- This is a high-priority discovery/composition defect.
- The fix should not be "prefix every endpoint with the page path". The
  application mount must come from explicit evidence such as index-page host
  configuration, client baseURL, public path, runtime request, or same-origin
  source placement.

Design rule:

- Extract configured path prefixes from index/config JavaScript and preserve
  the exact source and relation to the client or endpoint.
- Generate both the literal root candidate and a separately labeled
  contextual/prefixed candidate.
- Prefer a runtime-confirmed or explicit configured prefix over a page-path
  heuristic.
- Keep the candidate on the user-specified origin only; never follow a host
  found in configuration unless explicitly selected by the user.
- Add regressions for a mounted API, a true root API, and unrelated endpoint
  families under the same page.

### 13. Monaco secret_assignment false positives

Reported observation:

- Monaco editor token/theme definitions produced many high-severity
  secret_assignment findings.
- The observed false-positive rate for this class was reported as 100 percent.

Assessment:

- This is a high-priority finding-quality defect when the source is a known
  editor/theme/vendor asset.
- A global Monaco string blacklist is not sufficient: first-party application
  code can still contain a real secret next to an editor integration.

Design rule:

- Preserve asset provenance: vendor/editor/theme library, inline map, map source,
  or first-party application code.
- Treat token names, theme colors, grammar definitions, and editor metadata as
  non-secret patterns unless a concrete secret-shaped value is present.
- Keep high severity for validated credential-like assignments in first-party
  code, regardless of nearby Monaco usage.
- Add fixtures for Monaco token definitions, first-party editor configuration,
  and a genuine secret assignment.

## Priority Promotion

### P1 - Application context prefix association

This issue has now reproduced independently on three application mounts:

- /factoryResource/common/unlockUserCode
- /w-report-alm-web/... endpoints
- /PartManageCloud-app/login/checkUser

The shared failure mode is a root-path endpoint candidate returning 404 while an
evidence-supported application-mount form is reachable or redirects differently.
This is no longer a site-specific hypothesis. It is the first implementation
priority for the next code change, ahead of new fingerprints and generic
finding-noise work.

## Recurrence Update

### P1 - Application context prefix association

Fourth independent recurrence:

- /zcpd/... endpoints were emitted at the host root and returned 404.

Observed applications now include sfx, alm, jycloud, and pandian. This remains
the highest-priority endpoint-recall defect.

### P1 - JSEncrypt private-key marker false positive

Third independent recurrence:

- JSEncrypt PEM output/formatting code produced critical private-key findings.

Observed applications now include shuzhiclm, target-1, and pandian. This is no
longer a one-site library artifact.

Required correction:

- A PEM header/footer marker alone must not be a critical secret.
- Require a contiguous, extractable PEM payload with base64 body and successful
  private-key/DER validation before assigning critical severity.
- Treat key-formatting routines or isolated marker strings as informational
  library evidence, while retaining detection for real PEM private keys in
  first-party source.

## Delivery Priority

The engineering recommendation is accepted:

- P0/P1: fix application-context prefix association first because it causes
  repeated false 404s and wastes the endpoint discovery budget.
- P1: fix JSEncrypt private-key false positives next because they repeatedly
  pollute critical findings.

Acceptance criteria:

1. Context prefix:
   - Root and mounted candidates are both retained when evidence supports both.
   - Mounted candidates are generated from explicit configuration, source
     placement, or runtime evidence, not a blanket page-path rewrite.
   - Regressions cover sfx, alm, jycloud, and pandian-shaped mount paths.
   - External and private hosts found in JavaScript remain evidence-only.
2. JSEncrypt:
   - PEM marker-only and library-formatting fixtures do not produce critical
     findings.
   - A real contiguous PEM private-key fixture still produces critical.
   - The rule does not depend on a target-specific vendor blacklist.
