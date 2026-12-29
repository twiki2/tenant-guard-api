# Multi-Tenant Security-First Alerting API — design spec

Source: Gemini (Neon High) design reply 2026-12-29 in https://gemini.google.com/app/7e961164336330b0, reviewed by Muse against `project-spec-frozen-2026-12-29.md`. Gemini's numbers are estimates, not facts. Corrections from Muse's review are marked **[fix]** and win over Gemini's text where they differ.

Note on context: Gemini's previous last reply before the design was not the long plan reply but a follow-up after Mostafa chose "stable income in 6–9 months, backend bridge to AppSec": decision locked, Phase 0 Dec 30–Jan 3 (freeze/audit), Phase 1 Jan 4–Mar 7 (its estimate), roles ADMIN/WRITER/READER there, ending with an offer to write SPEC.md + THREAT_MODEL.md. The design below uses the frozen roles ADMIN/MEMBER/VIEWER.

## 1. Locked decisions
- Auth: both, split. JWT for users (manage tenants/members/API keys/webhooks/alerts); API keys for external systems (create/read alerts, read webhooks; max role MEMBER). Both produce one `AuthPrincipal(actorId, actorType, tenantId, role)`.
- Joining a tenant without email: user registers first; an ADMIN adds them by email + role (`POST /tenants/{id}/members`). No invite tokens, no SMTP.
- Tenant context: JWT requests send `X-Tenant-Id`, checked against `memberships` every request and matched to `{tenantId}` in path when present. API-key requests take tenant from the key row; a conflicting `X-Tenant-Id` → 403.
- Versions: Java 21 LTS. **[fix]** Gemini said Spring Boot 3.4.x / PostgreSQL 16 as assumptions; checked 2026-12-29: Boot 3.4 is out of free support, latest is 4.2.1 (2026-12-17), so generate with the current Initializr default 4.2.x and take whatever dependency names it emits. PostgreSQL 16 is still supported (to Nov 2028) but 18 is the mature default; use `postgres:18-alpine` in compose and CI. RLS design is identical either way.
- Dependencies: web, data-jpa, validation, security (minimal chain + BCrypt), flyway-core + flyway-database-postgresql, postgresql driver, a JWT library (Gemini: `com.auth0:java-jwt`), **[fix]** `spring-boot-starter-aop` (needed for the tenant-tx aspect; Gemini omitted it), **[fix]** actuator only if T02 uses `/actuator/health` (Gemini omitted it too) — or write a trivial `/health` controller and skip actuator. HttpClient5 only for the pinning stretch.
- Errors: RFC 9457 `ProblemDetail` via central `@RestControllerAdvice`, with `requestId`, no stack traces/table names/existence leaks.
- Pagination: offset `page` (0) / `size` (20, hard max 100), order `created_at DESC, id DESC`, response `{items,page,size,totalElements,totalPages}`.

## 2. Architecture
Packages under `com.tenantguard`: `config`, `security` (AuthFilter, JwtService, ApiKeyAuthenticator, AuthPrincipal, TenantContext, AuthorizationPolicy), `persistence` (TenantTxAspect, AuthLookupRepository), `auth`, `tenant`, `apikey`, `alert`, `webhook` (+ `webhook/ssrf`: WebhookUrlValidator, IpBlocklist, DnsResolver, SafeWebhookHttpClient, HmacSigner, WebhookSignatureVerifier).

Controls, in request order:
1. `AuthFilter`: parses `Authorization: Bearer` or `X-Api-Key`, verifies identity + membership, builds `AuthPrincipal`, stores in `TenantContext` (ThreadLocal), clears in `finally`. Controllers/services never read tenantId from the body.
2. `AuthorizationPolicy`: explicit call first line of every service method (`requireRole`, `requireJwt`).
3. Repository predicates: every tenant-owned query takes `tenantId` (`findByIdAndTenantId`).
4. PostgreSQL RLS: second layer if a WHERE is forgotten.

Tenant context into Postgres: `SET LOCAL` in the servlet filter fails (outside a transaction, auto-commit). `TenantTxAspect` runs inside `@Transactional` before service code and executes `SELECT set_config('app.current_tenant_id', :tenantId, true)` — third arg `true` = transaction-local, bind-parameter safe; value dies at commit/rollback, so Hikari pool reuse cannot leak it. **[fix]** Aspect ordering vs the transaction interceptor and self-invocation (service calling its own `@Transactional` method) must be verified in T11 with a test, not assumed.

DB roles: table owner bypasses RLS by default; SUPERUSER/BYPASSRLS always bypass. So: `migrator_user` owns tables, used only by Flyway; `app_user` is `NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE` with DML grants only, used by the app; `ENABLE` + `FORCE ROW LEVEL SECURITY` on isolated tables. Auth chicken-and-egg (looking up API key / membership before tenant is known) is solved with two narrow `SECURITY DEFINER` functions owned by migrator with fixed `search_path`: `auth_lookup_api_key(p_key_hash)`, `auth_check_membership(p_user_id, p_tenant_id)` (+ `auth_list_user_tenants`), `EXECUTE` granted to app_user only. **[fix]** Add `ALTER DEFAULT PRIVILEGES` so future tables get app_user grants automatically, and remember tenant creation: inserting the first ADMIN membership happens with no tenant context yet, so RLS `WITH CHECK` would reject it — the create-tenant transaction must `set_config` to the new tenant's id before inserting the membership (or use a definer function). Gemini did not address this; decide in T05, test it.

## 3. Schema
- `tenants`: id UUID PK, name VARCHAR(100) NN, created_at TIMESTAMPTZ NN default now().
- `users`: id UUID PK, email VARCHAR(255) NN UNIQUE, password_hash VARCHAR(255) NN, created_at. Unique index on LOWER(email).
- `memberships`: id UUID PK, tenant_id FK→tenants CASCADE, user_id FK→users CASCADE, role CHECK (ADMIN/MEMBER/VIEWER), created_at; UNIQUE(tenant_id,user_id), index(user_id).
- `api_keys`: id, tenant_id FK CASCADE, name, key_prefix VARCHAR(16), key_hash CHAR(64) UNIQUE, role CHECK (MEMBER/VIEWER), created_by FK→users, revoked_at NULL, created_at; index(tenant_id, created_at DESC).
- `alerts`: id, tenant_id FK CASCADE, title VARCHAR(200), severity CHECK (LOW/MEDIUM/HIGH/CRITICAL), status CHECK (OPEN/ACKED/RESOLVED) default OPEN, payload JSONB default '{}', created_by_type CHECK (USER/API_KEY), created_by_id, created_at, updated_at; indexes (tenant_id, created_at DESC, id DESC), (tenant_id, status, severity).
- `webhook_subscriptions`: id, tenant_id FK CASCADE, target_url VARCHAR(2048), secret_ciphertext TEXT, enabled BOOLEAN default true, created_at; index(tenant_id, enabled).
- `webhook_deliveries`: id, tenant_id FK CASCADE, subscription_id FK CASCADE, alert_id FK CASCADE, event_id UUID UNIQUE, attempt_count INT default 0, status CHECK (DELIVERED/FAILED/BLOCKED_SSRF), http_status NULL, error_code NULL, last_attempt_at NULL, created_at; index(tenant_id, subscription_id, created_at DESC).

RLS on memberships, api_keys, alerts, webhook_subscriptions, webhook_deliveries (tenants/users app-layer only, needed for register/login/create-tenant):
```sql
CREATE OR REPLACE FUNCTION current_tenant_uuid() RETURNS UUID LANGUAGE SQL STABLE AS $$
  SELECT NULLIF(current_setting('app.current_tenant_id', true), '')::uuid;
$$;
ALTER TABLE alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE alerts FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON alerts
  USING (tenant_id = current_tenant_uuid())
  WITH CHECK (tenant_id = current_tenant_uuid());
```
Unset setting → NULL → condition false → fail-closed (0 rows, writes rejected).

Flyway: V1 tenants/users/memberships (session 1, frozen) · V2 api_keys · V3 alerts · V4 webhook_subscriptions + webhook_deliveries · V5 RLS + definer functions + grants.

## 4. Endpoints (core only)
Status rules: 401 = missing/bad/expired credential or revoked key. 403 = valid identity, role lacks permission, or `X-Tenant-Id` for a tenant the user is not in, or API key on a JWT-only endpoint / conflicting tenant header. 404 = resource id not found **or belongs to another tenant** (no existence leak).

| Method & path | Auth/role | DTO fields | Returns |
|---|---|---|---|
| POST /api/v1/auth/register | public | email, password (≥12) | 201 {id,email} · 400 · 409 |
| POST /api/v1/auth/login | public | email, password | 200 {accessToken,expiresInSeconds} · 401 |
| POST /api/v1/tenants | JWT | name | 201 {id,name,role:ADMIN} |
| GET /api/v1/tenants | JWT | — | 200 [{id,name,role}] |
| POST /api/v1/tenants/{tenantId}/members | JWT ADMIN | email, role | 201 · 403 · 404 · 409 |
| PATCH /api/v1/tenants/{tenantId}/members/{userId} | JWT ADMIN | role | 200 · 403 · 404 |
| DELETE /api/v1/tenants/{tenantId}/members/{userId} | JWT ADMIN | — | 204 · 400 last admin · 403 · 404 |
| POST /api/v1/api-keys | JWT ADMIN + X-Tenant-Id | name, role (MEMBER/VIEWER) | 201 incl. plaintextKey once |
| GET /api/v1/api-keys | JWT ADMIN + X-Tenant-Id | — | 200 list, no hashes |
| DELETE /api/v1/api-keys/{id} | JWT ADMIN + X-Tenant-Id | — | 204 (revoke) · 404 |
| POST /api/v1/alerts | JWT/key ADMIN,MEMBER | title, severity, payload (≤8KB) | 201 |
| GET /api/v1/alerts | all roles | page,size,status?,severity? | 200 page |
| GET /api/v1/alerts/{id} | all roles | — | 200 · 404 |
| PATCH /api/v1/alerts/{id} | ADMIN,MEMBER | status (ACKED/RESOLVED) | 200 · 403 · 404 |
| DELETE /api/v1/alerts/{id} | JWT ADMIN | — | 204 · 403 · 404 |
| POST /api/v1/webhooks | JWT ADMIN + X-Tenant-Id | targetUrl, enabled | 201 incl. signingSecret once · 400 SSRF |
| GET /api/v1/webhooks | all roles | — | 200, no secret |
| DELETE /api/v1/webhooks/{id} | JWT ADMIN + X-Tenant-Id | — | 204 · 404 |
| GET /api/v1/webhooks/{id}/deliveries | all roles | page,size | 200 page · 404 |

**[fix]** JWT calls to tenant-scoped endpoints (alerts, api-keys, webhooks) all require `X-Tenant-Id`; Gemini's table only marked it on some rows.

## 5. Auth / RBAC
Email normalized trim+lowercase; login failure is one generic 401 (no account-existence leak). BCrypt cost 12. JWT HS256, secret ≥32 bytes from env, claims sub/iss/iat/exp(30 min)/jti, **no tenantId or role in the token** — membership+role read from DB per request so demotion/removal is instant. API key format `tg_live_{8-hex-prefix}_{32-base62}` from SecureRandom; store prefix + SHA-256(full key) only; plaintext shown once; revoke via `revoked_at`, checked in the lookup function.
Matrix: members/api-keys/webhook-write = ADMIN JWT only. Webhook+delivery read, alert read = all roles, key allowed. Alert create/patch = ADMIN/MEMBER (key capped MEMBER). Alert delete = ADMIN JWT only.
Anti-escalation: policy call first line of each service method; DB CHECK + validation cap key role at MEMBER; record DTOs without role/tenantId/id on register/alert/webhook (extra JSON fields ignored → mass assignment inert); last ADMIN cannot be removed/demoted (400).

## 6. Tenant isolation failure modes
Forgotten WHERE → RLS returns only active tenant's rows. Forged tenantId/role in body → ignored, context wins. Forged tenant in path/header by non-member → 403. Tenant A credential on tenant B resource id → empty result → 404. Missing tenant context (background bug) → NULL → 0 rows, writes rejected. API key + conflicting X-Tenant-Id → 403.

## 7. Webhook SSRF-safe delivery (small)
Validate at create and re-validate at delivery: https only (http only in test profile), reject userinfo, ports 443 only (80/test port in test profile), resolve DNS and check **every** resulting IP against the blocklist. Blocked IPv4: 0.0.0.0/8, 10/8, 100.64/10, 127/8, 169.254/16 (incl. metadata), 172.16/12, 192.0.0.0/24, 192.0.2/24, 192.168/16, 198.18/15, 224/4, 240/4. IPv6: ::/128, ::1/128, fc00::/7, fe80::/10, ff00::/8, IPv4-mapped ::ffff:0:0/96 (extract and re-check as IPv4). Checking resolved bytes catches decimal/octal/hex/shorthand literals.
DNS: injectable `DnsResolver` (real in prod, fake in tests). Core checks all records pre-connect and documents the remaining TOCTOU/rebinding window; IP pinning (HttpClient5 custom resolver, keep Host/SNI) is stretch T25.
Redirects: `Redirect.NEVER`, manual follow ≤3 hops (301/302/303/307/308), full URL+DNS+IP re-check per hop, else record BLOCKED_SSRF. Timeouts connect 2s / read 3s, response body cap 16KB.
Signing: headers `X-Webhook-Id` (event_id), `X-Webhook-Timestamp` (unix s), `X-Webhook-Signature: v1={hex HMAC-SHA256}` over `{timestamp}.{eventId}.{rawBody}`; verifier enforces ±300s window + eventId not seen in window, constant-time compare. Secret generated server-side (`whsec_` + 32 random bytes), stored AES-256-GCM encrypted (env key, random 12-byte IV per row, `base64(iv):base64(ct+tag)`), shown once, never logged.
Trigger without a queue: `AlertCreatedEvent` → `@TransactionalEventListener(AFTER_COMMIT)` + `@Async` bounded pool (4). Max 2 retries (200ms/600ms backoff, 0 in tests) on 5xx/timeout only, never on BLOCKED_SSRF/4xx. Result row in webhook_deliveries. **[fix]** The async thread has no TenantContext/ThreadLocal: pass tenantId explicitly in the event and set_config inside the delivery-recording transaction, including when reading subscriptions. **[fix]** Exploit-IT seam: a local test HttpServer + fake DNS does not by itself make the real HttpClient connect to the local server for a public-looking host; T18/T20 need an explicit test seam (injectable transport or test-profile allowlist for the local receiver) — design it then, don't fake the test.

## 8. Exploit tests
No Testcontainers: local `docker compose up -d postgres` init script creates `alerting_dev` + `alerting_test` and both roles; tests run profile `test` on alerting_test, tables cleaned in `@BeforeEach` via a migrator test datasource. CI: `services: postgres:18` **[fix: Gemini said 16]**, psql init step, `./mvnw verify`.
Unit: `IpBlocklistTest` (blocksPrivateAndLoopbackIpv4Ranges, blocksCloudMetadataIp169254169254, blocksIpv6LoopbackUlaLinkLocalAndIpv4MappedMetadata, blocksObfuscatedDecimalOctalHexIpLiterals); `WebhookSignatureVerifierTest` (acceptsValidHmacSignatureWithinReplayWindow, rejectsTamperedWebhookPayload, rejectsExpiredWebhookTimestampOutsideReplayWindow, rejectsReplayedWebhookEventId).
MockMvc + real Postgres `*ExploitIT`: TenantIsolationExploitIT (crossTenantAlertRead_returns404, crossTenantAlertDelete_returns404AndPreservesRecord, forgedTenantHeaderForNonMember_returns403, unscopedNativeQueryWithoutWhereClause_stillIsolatedByPostgresRls); RbacAndMassAssignmentExploitIT (viewerCreatingAlert_returns403, memberDeletingAlertOrCreatingApiKey_returns403, apiKeyAttemptingAdminMemberInvite_returns403, massAssignmentTenantIdAndRoleInAlertBody_isIgnored, revokedApiKey_returns401); WebhookSsrfExploitIT (createWebhookTargetingMetadataIp_returns400, webhookRedirectToMetadataIp_isBlockedAndLoggedAsBlockedSsrf, webhookDelivery_sendsValidHmacAndReceiverRejectsReplay; stretch: webhookDnsRebindingToLoopback_isBlockedOnPinnedDelivery).

## 9. Threat model (one page, condensed)
BOLA read/delete (API1) → tenant predicate + FORCE RLS + 404 → crossTenantAlertRead/Delete tests. Forgotten predicate → app_user NOBYPASSRLS + set_config + FORCE RLS → unscopedNativeQuery test. Tenant spoofing → membership check → forgedTenantHeader test. BFLA/escalation (API5) → policy + JWT-only + key role cap → viewer/member/apiKey tests. Mass assignment (API3) → allowlisted records → massAssignment test. Revoked key reuse (API2) → revoked_at check → revokedApiKey test. Direct/obfuscated SSRF (API7) → resolved-byte blocklist at create+delivery → metadata/obfuscated tests. Redirect SSRF → manual hop re-validation → redirect test. DNS rebinding (stretch) → IP pinning → rebinding test. Webhook forgery/replay → HMAC + window + eventId → verifier tests.

## 10. Repo / CI / compose / README
`tenant-guard-api/`: `.github/workflows/ci.yml`, `.semgrep/custom-rules.yml`, `docker/postgres/init-roles-and-dbs.sql`, `docker-compose.yml`, `docs/THREAT_MODEL.md`, `docs/SPEC.md`, `pom.xml`, `src/main/java/com/tenantguard/...`, resources (application.yml, application-test.yml, db/migration V1..V5), tests split `unit/` + `exploit/`.
CI jobs: build-and-exploit-tests (postgres service + init + verify); semgrep-sast (`p/java`, `p/owasp-top-ten`, custom rules banning auto-redirect and SQL concatenation). Compose: postgres (healthcheck pg_isready, init mount, dev+test DBs), app service. **[fix]** Ship checklist says `docker compose up` runs API + Postgres, so a minimal Dockerfile is core, not cuttable T28; deployment stays optional.
README: problem + security architecture flow; threat-model link; quickstart (compose up postgres, ./mvnw verify); exploit-test matrix; key decisions (non-owner app_user, set_config local, 404 cross-tenant, V1 limits incl. rebinding window).

## 11. Tickets (Gemini's order; 24 core + 4 cuttable; its estimate 6–8 weeks core at 25 min most days — estimate only, several tickets will take 2 sessions)
T01 bootstrap+compose+V1 (frozen session 1) · T02 ProblemDetail handler + health · T03 register/login/BCrypt/JWT · T04 AuthFilter+TenantContext+policy (escape rule: >2 sessions blocked on Spring Security → plain servlet filter) · T05 tenants+members endpoints (incl. **[fix]** create-tenant RLS context) · T06 V2+API keys CRUD/revoke · T07 API-key auth in filter · T08 V3+alerts CRUD+pagination · T09 V4+webhook schema+AES-GCM secret · T10 V5 RLS+definer functions+grants · T11 TenantTxAspect set_config (+ ordering test) · T12 TenantIsolationExploitIT · T13 RbacAndMassAssignmentExploitIT · T14 IpBlocklist+tests · T15 WebhookUrlValidator+DnsResolver · T16 webhook endpoints · T17 HMAC signer/verifier+tests · T18 SafeWebhookHttpClient redirects/caps (+ test seam) · T19 delivery trigger+retries (explicit tenantId into async) · T20 WebhookSsrfExploitIT · T21 GitHub Actions CI · T22 Semgrep job+custom rules · T23 THREAT_MODEL.md · T24 README + clean-room rerun + minimal Dockerfile **[fix: pulled into core]**.
Cuttable: T25 DNS-rebinding pinning · T26 audit log **[fix: reject — fifth subsystem, stays cut unless Saturday manager revives]** · T27 login rate limit (nice, not core) · T28 optional deploy.
**[fix]** T01 as written (repo+skeleton+compose+init roles/DBs+V1+app boots) is likely 45–90 min first time, not 25; attendance counts at 25 active minutes and the ticket carries to the next day, no catch-up pile. Same warning for T03/T05/T08/T10/T19.

## 12. Cut list
Frontend/admin panel · OAuth2/OIDC/authorization server · password-reset/invite email · refresh-token rotation · Testcontainers/Trivy · Kafka/RabbitMQ/Redis/outbox worker · Kubernetes/Prometheus/Grafana/OTel · Swagger UI customization · automated key/secret rotation · soft-delete everywhere (only api_keys.revoked_at) · audit log (T26, rejected above).

## 13. Conflicts with frozen spec
Gemini: none substantive; users/memberships belong to Auth/Tenants, webhook_deliveries is a read-only sub-resource, replay is proven via the verifier class + test receiver since this API is the sender. Muse additions: version bumps (Boot 4.2.x, Postgres 18), missing aop/actuator dependencies, create-tenant RLS context, async tenant propagation, webhook test seam, Dockerfile into core, audit log rejected, X-Tenant-Id required on all tenant-scoped JWT calls.

## 14. Decisions (Gemini's 3, Muse defaults locked unless Mostafa objects)
1. JPA over JdbcClient — locked (job-market standard; one native query in the RLS test).
2. API key max role MEMBER — locked.
3. Minimal SecurityFilterChain + manual AuthFilter, escape after 2 blocked sessions — locked.
None of these blocks T01.
