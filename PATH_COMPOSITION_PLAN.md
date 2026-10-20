# Path Composition Plan

## Input Evidence

- ui_route: runtime/static route config and navigation APIs
- app_prefix: generic root segment used as application mount
- api_namespace: API-only middle prefix such as /api/external
- client_base: explicit axios.create({ baseURL }) or equivalent
- endpoint_stem: table-like leaf path such as /login/QUERY/B
- full_path: already complete request path from runtime or high-confidence static extraction
- sensitive_guess: built-in fallback wordlist candidates

Each evidence item must preserve:

- source_url
- relation_id
- position
- provenance

## Allowed Composition

1. client_base + endpoint_stem
2. app_prefix + client_base + endpoint_stem
3. trusted api_namespace + backend-shaped endpoint
4. runtime-confirmed full_path reversed into:
   - app_prefix
   - api_namespace
   - endpoint_stem
   and then generalized only to same-family siblings

## Ranking Buckets

1. runtime-confirmed
2. runtime_aligned_prefix_chain
3. linked_api
4. inferred_api_prefix
5. direct_endpoint
6. route
7. generic
8. sensitive_guess
9. variant

Probe budgets should prefer higher buckets and cap low-value kinds separately.

## Family Rules

- Family key: first two concrete path segments of an endpoint-like path.
- Runtime-aligned prefix chains may only generalize within the same family and same source bundle.
- Do not let one confirmed family unlock unrelated families.

## Forbidden Composition

- Route-heavy cartesian products
- Cross-bundle generic prefix + generic endpoint without runtime or relation evidence
- Prefix chains learned from one family applied globally
- Backup/archive/path variants derived from non-file-like paths
- Sensitive wordlist probing when no successful seed content exists

## Regression Targets

1. TLS failure must skip discovery instead of producing empty-scan candidates.
2. /thirdparty + /api/external + /login/QUERY/B style paths must be reconstructable only after runtime anchoring.
3. Login-family anchoring must not unlock supplier-family paths without evidence.
4. /api/external style namespace strings must not spawn .zip/.bak/... variants.
