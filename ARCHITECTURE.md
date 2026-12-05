# Lenskart IdP — Architecture & Change Log

> Identity Provider, Single Sign-On, and Identity Governance platform for Lenskart.
> **Repository:** [github.com/ravione9/idp](https://github.com/ravione9/idp)
> **Production hostname (target):** `idp.lenskart.com`
> **Dev server:** `http://192.168.24.254:8080` (host `pam-2`, install dir `/opt/idp`)

This document is the **living source of truth** for the system. It is updated on every architectural change. The most recent change is at the top of [§ Change Log](#change-log).

---

## Table of contents

1. [Mission](#1-mission)
2. [High-level architecture](#2-high-level-architecture)
3. [Tech stack](#3-tech-stack)
4. [Service topology](#4-service-topology-dev)
5. [Authentication & sessions](#5-authentication--sessions)
6. [SAML 2.0 IdP](#6-saml-20-idp)
7. [Database & migrations](#7-database--migrations)
8. [API surface](#8-api-surface)
9. [Frontend (web console)](#9-frontend-web-console)
10. [Configuration (env vars)](#10-configuration-env-vars)
11. [Deployment](#11-deployment)
12. [Operations runbook](#12-operations-runbook)
13. [Security model](#13-security-model)
14. [Roadmap](#14-roadmap)
15. [Change log](#15-change-log)

---

## 1. Mission

Lenskart IdP is a unified platform that delivers **enterprise SSO + Identity Governance + Privileged Access**, modelled on best-of-breed commercial products. The feature catalogue below is the contract — the live admin sidebar mirrors it.

**Access Management** *(modelled on miniOrange, OneLogin, Entrust Identity, Okta, Auth0)*
- Multi-protocol SSO: SAML 2.0, OIDC / OAuth 2.0, WS-Federation, JWT, header-based (legacy proxy)
- Inbound federation: Google Workspace OIDC, future LDAP/AD bind
- Strong authentication: TOTP, WebAuthn / passkeys, Email/SMS OTP, push, hardware tokens, PKI, magic-link, security questions
- Adaptive / risk-based authentication: geo-velocity, IP rules, device fingerprint, behavioural baseline → ALLOW / MFA / DENY / BLOCK
- Application launcher portal (miniOrange-style tile grid) and admin SP registry
- Login customization (logo, theme, copy, per-tenant branding)
- Application discovery (find unsanctioned SaaS via Workspace logs / browser proxy)

**Identity Governance & Administration** *(modelled on SailPoint IdentityNow / IdentityIQ, Saviynt, RSA IGA, Oracle Identity Governance)*
- Joiner / Mover / Leaver lifecycle (driven by HRMS feed) with state machine
- Identity profiles per population (employees, contractors, partners, customers)
- Application catalogue with entitlements, business roles and birthright access
- Pluggable connector framework: SCIM, REST, LDAP, JDBC, Google, Slack, GitHub, AD, AWS IAM, Azure AD, Okta, Salesforce
- Self-service access request → multi-level approval → automated fulfilment
- Periodic access review / certification campaigns (manager / app owner / role owner)
- Segregation-of-Duties policies and violation detection
- Risk scoring (per-identity and per-login)
- Workflow library + event triggers + notification dispatcher
- Compliance reports (SOX, GDPR, HIPAA, PCI-DSS) with evidence retention
- Tamper-evident hash-chained audit trail

**Privileged Access Management** *(modelled on miniOrange PAM, CyberArk, BeyondTrust)*
- Privileged resources (SSH / RDP / DB / web admin consoles)
- Just-in-time elevation with auto-expiry
- Credential vault (KMS-rooted, auto-rotation)
- Session recording (terminal + screen) with playback
- Service / system account inventory and certification

> **Authentication note (May 2026):** Zoho is **not** a sign-in provider for this portal. Zoho Mail is consumed as a **SAML application** (this IdP issues assertions to `zoho.com`). End users sign in with local password or Google Workspace OIDC, then click the Zoho Mail tile in *My Applications*.

> **Implementation status:** see §15 Roadmap and the per-page status badges in the admin console (Live / Schema+Read API / Scaffolded / Planned). The schema is intentionally ahead of the service code so each phase only needs to flip features on.

---

## 2. High-level architecture

```
                   ┌──────────────────────────────────────────────┐
                   │                  Browser                     │
                   │  Vanilla-JS SPA  (web/index.html + app.js)   │
                   └──────────┬─────────────────────────┬─────────┘
                              │ session cookie          │ /saml/sso
                              ▼                         ▼
   ┌──────────────────────────────────────────────────────────────────┐
   │                     LILG API (Node 22, Express)                  │
   │                                                                  │
   │  ┌─────────────┐  ┌──────────────┐  ┌──────────────────────────┐ │
   │  │  /auth/*    │  │  /api/*      │  │  /saml/*                 │ │
   │  │  Local +    │  │  me, apps,   │  │  IdP metadata,           │ │
   │  │  Google +   │  │  admin/*,    │  │  SP-init SSO,            │ │
   │  │  Zoho +     │  │  audit, ...  │  │  IdP-init launch         │ │
   │  │  MFA        │  │              │  │                          │ │
   │  └─────────────┘  └──────────────┘  └──────────────────────────┘ │
   │                                                                  │
   │  Migrations runner ── Rate limiter ── Pino logger                │
   └──────────┬─────────────────────────┬─────────────────────────────┘
              │                         │
              ▼                         ▼
   ┌──────────────────┐         ┌──────────────────┐
   │  MySQL 8         │         │  Redis 7         │
   │  - employees     │         │  - sessions      │
   │  - lilg_sessions │         │  - mfa challenges│
   │  - saml_*        │         │  - rate limit    │
   │  - mfa_secrets   │         │  - sched locks   │
   │  - audit_log     │         └──────────────────┘
   │  - ...           │
   └──────────────────┘
              │
              ▼
   ┌──────────────────┐         ┌──────────────────┐
   │  Outbox worker   │ ──SQS── │  Adapters:       │
   │  (Node)          │         │  Google, Zoho,   │
   │                  │         │  AD, Slack, ...  │
   └──────────────────┘         └──────────────────┘
```

---

## 3. Tech stack

| Layer | Choice | Why |
|---|---|---|
| Runtime | Node.js 22 (Alpine) | Modern, ESM-native, long-term support |
| Language | TypeScript 5 (strict) | Type safety; compiles to ESM |
| HTTP | Express 4 | Battle-tested, simple, well-supported |
| DB | MySQL 8 (`mysql2/promise`) | Enterprise standard at Lenskart |
| Cache / sessions | Redis 7 (`ioredis`) | Hot session lookup, MFA challenges, rate limits, scheduler locks, outbox leader |
| SAML | `samlify` | SAML 2.0 IdP/SP with signing/validation |
| OIDC verification | `jose` | JWKS-based JWT verification |
| Password | `bcryptjs` | Salted bcrypt at rest |
| MFA | `otplib` v13 + `qrcode` | RFC 6238 TOTP, QR enrollment |
| Validation | `zod` | Runtime schema validation for env + request bodies |
| Logging | `pino` + `pino-http` | Structured JSON logs |
| Frontend | Vanilla JS modules + custom CSS | Single static file, no build step |
| Container | Docker (multi-stage) + docker-compose v1 | Single-tier dev deploy |
| Local AWS | LocalStack | SQS for the outbox in dev |

> **Why no React (yet)?** The dev environment (docker-compose v1.29) is fragile; a build pipeline adds risk. Vanilla JS is intentional until we move past dev. See [Roadmap](#14-roadmap).

---

## 4. Service topology (dev)

`docker-compose.dev.yml` defines a single-tier stack on port **8080**:

| Container | Image | Port | Purpose |
|---|---|---|---|
| `idp-api` | built from `Dockerfile` (`node:22.17.1-alpine3.22`) | 8080, 443→8443, 1812/udp | Express app + static SPA |
| `idp-worker` | same image, different command | — | Outbox poller (Adapter dispatcher) |
| `idp-mysql` | `mysql:8.0.42` | internal | DB (`MYSQL_ROOT_PASSWORD` / `MYSQL_PASSWORD` from `.env`) |
| `idp-redis` | `redis:7.4.3-alpine` | internal | Sessions, MFA challenges, rate limits, sched locks |
| `idp-localstack` | `localstack/localstack:4.3.0` | internal | SQS in dev |

Compose hardening: `security_opt: no-new-privileges`, `cap_drop: ALL` (+ minimal `cap_add`), memory limits, healthchecks on all services. MySQL passwords are **not** hardcoded in compose files.
Host `:443` / `:1812` remain for Cloudflare Full SSL and RADIUS (privileged ports — accepted for edge IdP).
The IdP signing keys used by SAML are stored on named volume `saml-keys` mounted at `/app/data/saml` to keep certificate fingerprints stable across API container rebuilds.

---

## 5. Authentication & sessions

### 5.1 Sign-in methods

| Method | Endpoint | Status |
|---|---|---|
| Local password | `POST /auth/local/login` | Live |
| AD-synced corporate password | `POST /auth/local/login` (LDAP bind fallback when no `local_accounts` row) | Live |
| Local password + TOTP / OTP / passkey | `POST /auth/local/login` then verify routes | Live |
| Email OTP MFA | `/api/me/mfa/email/*`, login `mfa-send-otp` | Live |
| SMS OTP MFA | `/api/me/mfa/sms/*`, login `mfa-send-otp` | Live (requires `SMS_API_URL` or dev log) |
| WebAuthn / passkeys | `/api/me/mfa/webauthn/*`, login `mfa-webauthn/*` | Live |
| Google Workspace OIDC | `GET /auth/google` → `GET /auth/google/callback` | Live (env defaults + optional Admin GUI DB override) |
| Risk-based MFA step-up | `POST /auth/local/login` (engine in `src/services/adaptive-auth-engine.ts`) | Live |

> **Removed:** Zoho OIDC was an inbound sign-in provider in the original design. It has been removed — Zoho Mail is now consumed as a SAML application (see §6.4). The legacy `/auth/zoho` endpoints respond with HTTP 410 Gone.

Google OIDC credentials are resolved in this order:
1. `general_settings.google_oidc_*` (set from **Admin → Authentication**)
2. `.env` fallback (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_HOSTED_DOMAIN`)

**Multi-domain Workspace tenants:** `google_oidc_hosted_domain` and the Google Directory connector **Workspace domains** field accept multiple domains (comma or newline separated, e.g. `lenskart.com`, `lenskart.in`, `dealskart.in`). Portal Google sign-in validates the user’s email domain against the merged allowlist (Authentication settings + active `google-workspace` connector). Directory sync uses `customer: my_customer` and imports users from all domains on the tenant when sync scope is blank.

### 5.2 Session model

- Sessions are stored in **MySQL** (`idp_sessions`) and cached in **Redis** (`idp:session:<id>`).
- Session ID = `uuid v4`. Cookie value is `<id>.<HMAC-SHA256(SESSION_SECRET, id)>` (base64url).
- **Timeouts** (General Settings → Session; env fallback `SESSION_TTL_CORPORATE_HOURS`):
  - **Idle** (`default_session_hours`) — session ends after this many hours with no activity; sliding window refreshes `expires_at` / cookie on each authenticated request.
  - **Absolute** (`session_absolute_hours`) — hard cap from login; never exceeded even with activity.
  - Initial TTL = `min(idle, absolute)`.
- Cookie flags: `HttpOnly`, `SameSite=Lax` (never `None`). `Secure` is on in production but **off** when `COOKIE_SECURE=false` (dev plain HTTP). Cloudflare edge cookies (`__cf_bm`, `_cfuvid`) are not set by this app.
- `X-Powered-By` is disabled (`app.disable('x-powered-by')`).
- Admin SPA modules (`/js/api-admin.js`, `/js/views-admin.js`, `/js/views-stubs.js`) require a portal session; public `/js/api.js` exposes only end-user / auth helpers.
- Portal SPA runs a client idle watchdog (logs out when the tab is idle); server still enforces idle/absolute on every auth check.
- Each session records **public IP** (`ip`), **device** (`device_info`), and **location** (`geo_location`). Gmail-style attribution — no workstation agent required:
  1. **`device_info`** — parsed from the `User-Agent` at login time (e.g. `Chrome · Windows 10/11`). Always populated synchronously.
  2. **`ip`** — endpoint public IP via `getClientIp()` (`CF-Connecting-IP` → `True-Client-IP` → `X-Real-IP` → `X-Forwarded-For` public hops → socket). Skips private IPs and the IdP host EIP (`SERVER_PUBLIC_IP` / EC2 IMDS).
  3. **`geo_location`** — async IP geolocation after login (e.g. `Mumbai · India` via ip-api.com). Fire-and-forget; never blocks login.
- Migrations **`024_drop_client_mac.sql`** and **`025_session_geo_device.sql`** removed agent-dependent columns (`client_hostname`, `client_local_ip`, `client_mac`).

### 5.3 Master administrator

A bootstrap account is provisioned from `MASTER_ADMIN_EMAIL` + `MASTER_ADMIN_PASSWORD` on every startup. Password is synced (re-hashed) when the env value changes.

### 5.4 MFA (multi-method)

Supported methods (policy-controlled via `mfa_policy.allowed_methods` + optional per-group `mfa_group_policies`):

| Method | Storage | Login verify |
|--------|---------|--------------|
| **TOTP** | `mfa_secrets.secret_b32` | 6-digit authenticator code |
| **Backup codes** | `mfa_secrets.backup_codes` (bcrypt hashes) | 8 hex chars |
| **Email OTP** | `mfa_method_enrollments` + Redis challenge | 6-digit code emailed at login |
| **SMS OTP** | `mfa_method_enrollments` + Redis challenge | 6-digit code via `SMS_API_URL` |
| **WebAuthn / passkeys** | `webauthn_credentials` | Passkey assertion at login |

- Per-user TOTP secret in `mfa_secrets` (Base32, 160-bit).
- Additional enrollments in `mfa_method_enrollments` (migration `034_mfa_extended_methods.sql`).
- MFA is **enabled** when the user has any active method (TOTP, OTP enrollment, or passkey).
- MFA is required when **any** of these conditions match:
  - adaptive engine returns `MFA` / `STEP_UP`
  - user has any active MFA method (unless in an excluded group — see below)
  - user-level enforcement (`employees.mfa_enforced = 1`)
  - group policy enforce (`mfa_group_policies.enforce = 1` for a group the user belongs to)
  - global policy `mfa_policy.global_enforce = true`
  - admin policy `mfa_policy.enforce_for_admins = true` (opt-in; default **off**) and role is a portal operator (`ADMIN` / `SUPER_ADMIN` / other console roles). Not hard-coded — turn on under **Admin → Strong Auth Methods**.
- **Application-level MFA (critical apps)** — `mfa_policy.critical_app_mfa` (default on) + `applications.require_mfa = 1`. At SAML `/saml/launch|sso` and OIDC `/oauth/authorize`, if the portal session has no fresh MFA within `critical_app_mfa_max_age_seconds` / per-app `mfa_step_up_max_age_seconds` (default 300), the user is redirected to `/login?app_mfa=1` for a session step-up (`POST /auth/session/mfa-challenge`). Remember-device does **not** skip this. Configure under **Admin → Strong Auth Methods** (policy + app list) or on each SAML app (“Critical application — require MFA at launch”). Migration `055_critical_app_mfa.sql`.
- Group exclusions: `mfa_policy.excluded_group_ids` **overrides global/admin MFA** — members skip enrollment prompts and skip challenges that would fire only because MFA is already enrolled. Does **not** bypass per-user Enforce, group-policy Enforce, or adaptive `MFA`/`STEP_UP`.
- **Group method policies** (`mfa_group_policies`, migration `038`): Admin → Strong Auth Methods → **MFA Policies** tab. Global `allowed_methods` is the ceiling; if the user is in any group with an active policy, allowed methods = intersection(global, union(group policies)). Users with no matching group policy use global methods only.
- Login flow when MFA is enabled:
  1. Password (or Google) succeeds.
  2. If Adaptive Auth returns `MFA` / `STEP_UP` → always challenge (risk overrides trust).
  3. Else if MFA enrolled and this browser has a valid **remember-device** cookie (`mfa_policy.remember_device_hours`, default 24) → skip MFA and issue session.
  4. Else → MFA challenge via TOTP/backup (`POST /auth/local/login/mfa-verify`), email/SMS OTP (`mfa-send-otp` then verify), or passkey (`mfa-webauthn/*`).
- **Remember device** — after successful MFA (or enrollment confirm), sets httpOnly cookie `idp_mfa_trust` (HMAC-signed, bound to empId + User-Agent). Configure under **Admin → MFA Methods → Remember MFA on this browser (hours)**. `0` = always prompt. Cleared on self-service MFA disable.
- Self-service enrollment: `GET/POST /api/me/mfa/*` (TOTP, email, SMS, WebAuthn register).
- Email/SMS delivery: configure in **Admin → MFA Methods → OTP delivery channels** (`general_settings`). Email supports **SMTP** or **HTTP API** (`POST { to, subject, body, from }`). Optional `.env` fallbacks still work if GUI fields are empty.
- Email/SMS OTP codes: **15-minute** Redis TTL, starting **after** delivery succeeds (not when the user clicks send). Login verify returns method-specific errors (wrong email code vs expired vs authenticator).
- Dev without SMTP/SMS: enable **Development mode** in the GUI (or `MFA_OTP_DEV_LOG` / `SMS_DEV_LOG` env).
- WebAuthn RP: `WEBAUTHN_RP_ID` (defaults to request hostname), `WEBAUTHN_RP_NAME` (defaults to `Lenskart IdP`).
- Login flow when MFA is **required but not yet enrolled** (unchanged grace-period path via TOTP enrollment at login).
- MFA verify and enroll challenges live in Redis (verify: 10 min; enroll: 1 h with sliding refresh on each step).

### 5.5 Rate limiting

`/auth/local/login`, `/auth/local/login/mfa-verify`, `/auth/local/login/mfa-enroll`, `/auth/local/login/mfa-enroll/confirm`, and `/auth/local/login/mfa-enroll/defer` are rate limited at **10 requests / minute / (IP+email or IP+challenge)** via a **Redis fixed-window** counter (`src/auth/rate-limit.ts`, keys `idp:rl:*`, atomic Lua `INCR` + `PEXPIRE`). Same middleware signature as before; cluster-safe across API replicas. On Redis errors the limiter **fails open** (allows the request and logs a warning).

**MFA challenge TTL:** verification challenges expire after **10 minutes** (`MFA_CHALLENGE_TTL_S`). Enrollment challenges last **1 hour** (`MFA_ENROLL_CHALLENGE_TTL_S`) and refresh on each enroll / confirm / defer step so QR setup is not cut off mid-flow.
Every attempt (success or failure) is logged to `auth_attempts` for forensics.

### 5.6 Adaptive / Risk-based Authentication

**Engine:** `src/services/adaptive-auth-engine.ts` — evaluates active policies from `adaptive_auth_policies` against a `LoginContext` and returns the highest-severity matching action.

**Decision priority:** `BLOCK > STEP_UP > MFA > ALLOW`

**Authentication logic matrix:**

| Condition | Action |
|---|---|
| Corporate Network + Managed Device + Risk Score < 30 | ALLOW (primary auth only) |
| External Network + Managed Device | MFA |
| External Network + Unmanaged Device | STEP_UP (MFA + device-verification flag) |
| High-Risk Country (`CN`, `RU`, `KP`, `IR`, `BY`, `CU`, `SD`, `SY`, `VE`, `LY`, `MM`, `AF`) | BLOCK |
| TOR exit node / anonymous proxy IP | BLOCK |
| Impossible travel (country changed in < 4 h since last session) | MFA |
| New / unrecognised device | MFA |
| Risk score ≥ 60 | STEP_UP |
| Sensitive app (`Finance`, `HR`, `ERP`, `CRM`, `PAM`, `Administration`) + external network | MFA |
| Privileged role (`ADMIN`, `SUPER_ADMIN`, `IT_OPS`, `SECURITY`) | MFA (hard-coded override regardless of policies) |
| Any unmatched external login (catch-all, priority 999) | MFA |

**Supported condition types** (stored as JSON in `adaptive_auth_policies.conditions_json`):

| Type | Parameters |
|---|---|
| `IP_RANGE` | `values: string[]` — CIDR or dot-prefix list |
| `NETWORK_TYPE` | `values: ('CORPORATE'\|'EXTERNAL'\|'TOR'\|'PROXY')[]` |
| `DEVICE_MANAGED` | `value: 'true'\|'false'` — corporate IP proxies managed status |
| `NEW_DEVICE` | *(no extra fields)* |
| `IMPOSSIBLE_TRAVEL` | *(no extra fields)* |
| `COUNTRY` | `op: 'in'\|'not_in'`, `values: string[]` — ISO 3166-1 alpha-2 |
| `USER_ROLE` | `values: string[]` |
| `RISK_SCORE` | `op: 'gt'\|'gte'\|'lt'\|'lte'`, `value: number` (0–100) |
| `SENSITIVE_APP` | *(no extra fields)* — matches apps in sensitive categories |
| `TOR_PROXY` | *(no extra fields)* — ip-api.com `proxy` flag |

**Risk score signals** (computed per login, additive):

| Signal | Score contribution |
|---|---|
| New device | +20 |
| High-risk country | +30 |
| TOR / proxy IP | +30 |
| Hosting/datacenter egress IP | +10 |
| Impossible travel | +25 |

**Login flow with adaptive auth (`POST /auth/local/login`):**

1. Password verified (local hash or AD fallback).
2. Adaptive engine evaluates context → `ALLOW / MFA / STEP_UP / BLOCK`.
3. `BLOCK` → HTTP 403 `ADAPTIVE_BLOCKED` — login rejected immediately.
4. `MFA` or `STEP_UP` → MFA challenge issued (`{mfaRequired:true, challengeId, stepUp}`).
   - If user has not enrolled TOTP → `{enrollRequired:true, enrollChallengeId}` and inline enrollment UI (QR + confirm).
5. `ALLOW` and user has TOTP enrolled → MFA challenge issued (preserves existing voluntary MFA).
6. `ALLOW` and no TOTP → session issued directly.

**`STEP_UP`** means MFA **plus** a manager-approval workflow is recommended. The `stepUp: true` flag is returned to the frontend so it can display an additional notice; the auth flow itself still requires TOTP.

**Geo detection:** ip-api.com free tier (synchronous, 4 s timeout). Private/RFC-1918 IPs are treated as corporate and skip the geo call. Country data written to `idp_sessions.geo_location` by the async `enrichSessionGeo` helper (fire-and-forget after session creation).

**Default policies** are seeded by migration `027_adaptive_auth_enhancements.sql` and are editable via **Admin → Adaptive Auth Policies**.

---

## 6. SAML 2.0 IdP

### 6.1 Endpoints

| Endpoint | Purpose |
|---|---|
| `GET  /saml/metadata` | IdP metadata XML (ADMIN+ session required; shared with SP admins during onboarding) |
| `GET/POST /saml/sso` | SP-initiated SSO (`AuthnRequest` via Redirect or POST binding) |
| `GET  /saml/resume/:pendingId` | Resume SP-initiated SSO after portal sign-in (pending `AuthnRequest` in Redis) |
| `GET  /saml/launch/:slug` | IdP-initiated launch (browser → app tile click) |

**Unauthenticated SP-initiated flow:** when `/saml/sso` receives an `AuthnRequest` without a session, the IdP stores the request in Redis (5 min TTL) and redirects to `/login?returnTo=/saml/resume/<id>`. The user signs in with **local password** or **Google OIDC**; after auth, the browser hits `/saml/resume/<id>`, which temporarily applies the stored `query`/`body` on the live Express request (does **not** clone via `{...req}`), issues the assertion, and only then deletes the Redis key (so a failed resume can retry within the TTL). **If a portal session cookie is already present**, `/saml/sso` and `/saml/launch/:slug` reuse it. **Critical apps** (`applications.require_mfa` + policy `critical_app_mfa`) still require a fresh MFA step-up before the assertion is issued. The login page short-circuits to `returnTo` when `/api/me` succeeds **unless** `app_mfa=1` (critical-app step-up). Browser navigations get HTML error pages (not JSON) when SP resolution or assertion fails.

**Assertion shape** (`src/saml/idp.ts`): login responses always include a WebSSO `AuthnStatement` (`AuthnInstant`, `SessionIndex`, `PasswordProtectedTransport`) plus an `AttributeStatement` built from the SP `attribute_map` (never an empty `AttributeStatement` — that fails `saml-schema-protocol-2.0.xsd`). Default attributes include `email`/`mail` and `displayName` for auto-provisioning SPs (e.g. SentinelOne). samlify leaves `{AuthnStatement}` empty unless a `loginResponseTemplate` + `customTagReplacement` fills it. **IdP-initiated** (portal tile) responses omit `InResponseTo` entirely. Template tag replacement matches `="{Tag}"` for attributes and treats `{InResponseToAttr}` / statement blocks as raw XML — samlify’s optional-leading-quote replacer must not be used here (it turns SP-initiated `InResponseTo` into `&quot;…&quot;` and fails XSD).

**Signing** (per SP, migration `039`): `sign_assertions` / `sign_response` (default both true). Response signature uses explicit `signatureConfig` (Issuer → Signature). If both toggles are off, Assertion signing is forced. Algorithm: RSA-SHA256 (samlify default).

**Attribute mapping:** Admin UI + API edit `attribute_map` (SAML attribute name → employee field). NameID **value** comes from `nameid_attribute` (default `email_corp`). When `merge_default_attrs` is true (default), `DEFAULT_ATTRIBUTE_MAP` is merged under the SP map — includes `firstName`, `lastName`, `email`, and `objectGUID` (from `employees.ad_object_guid`, populated by AD sync). Mappable employee fields are listed at `GET /api/admin/saml-apps/attribute-fields`.

**Group release (optional, migration `072`):** per SAML SP, `release_groups` adds a **multi-valued** SAML attribute (default name `groups`) with active **identity** group membership from `groups` / `group_members` (not tag groups). Values are group **name** or directory **external_id** (`groups_value_format`). Apps map these strings to in-app roles; Application Access Policy still controls launch entitlement.

**Autodesk SSO:** Autodesk requires case-sensitive SAML attributes `firstName`, `lastName`, `email`, and `objectGUID` (plus NameID = email). Ensure AD directory sync has run so `ad_object_guid`, `first_name`, and `last_name` are populated; `merge_default_attrs` on the Autodesk SP must stay enabled (default).

### 6.2 Service Provider registry

Each SAML application is registered in `saml_service_providers`:

| Field | Description |
|---|---|
| `slug` | URL-safe identifier (`darwinbox`, `servicenow`, …) |
| `entity_id` | SP's SAML EntityID |
| `acs_url` | SP's Assertion Consumer Service URL |
| `slo_url` | (optional) Single Logout URL |
| `default_relay_state` | (optional) Default RelayState / post-login redirect URL for IdP-initiated launch |
| `nameid_format` | Default: `urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress` |
| `nameid_attribute` | Employee field used as NameID value (default `email_corp`) |
| `attribute_map` | JSON map of SAML attribute → employee field |
| `sign_assertions` | Sign Assertion (default true) |
| `sign_response` | Sign Response message (default true) |
| `merge_default_attrs` | Merge IdP default attribute map (default true) |
| `release_groups` | Emit identity group list in assertion (default false) |
| `groups_attribute_name` | SAML attribute name for group list (default `groups`) |
| `groups_value_format` | `NAME` or `EXTERNAL_ID` |
| `entitlement_rule` | JSON ABAC rule (`all_active`, `roles`, `dept_ids`, `deny_ilg_states`) |

**Launch entitlement** (`evaluateAppLaunch` / `canUserLaunchApp` in `src/services/app-access-policy.ts`) is evaluated for `GET /api/apps`, `/saml/launch/:slug`, SP-initiated SSO (including `/saml/resume`), `/oauth/launch/:slug`, and `/oauth/authorize` (when the client is linked to `applications` via `oidc_clients.app_id`):

| Condition | Who may launch |
|---|---|
| **`allow_all_users = 1`** on `applications` | **Any** user who passes ILG (`ACTIVE` / `REACTIVATED`). Set via **Assign Access → Assignment Type: All users**. IP allowlist still enforced at SSO launch. |
| **Active SAML SP** (any slug in `saml_service_providers`) | **Only** users with an explicit Application Access Policy grant (USER / GROUP / TAG_GROUP), unless `allow_all_users` is on. Birthright via `entitlement_rule.all_active` is **not** enough. On check, the SP is auto-mirrored into `applications` as `RESTRICTED` if missing. |
| **Active OIDC client** (linked to `applications` via `oidc_clients.app_id`) | **Only** users with an explicit Application Access Policy grant, unless `allow_all_users` is on. On check, the client is auto-mirrored into `applications` as `RESTRICTED` if missing (`ensureOidcAppMirrored`). |
| Non-SAML catalog app with `visibility = RESTRICTED` **or** any active assignment | Explicit grant only (or `allow_all_users`) |
| Other non-SAML catalog apps | Grant **or** `entitlement_rule` birthright (or `allow_all_users`) |
| **IP allowlist** (`applications.allowed_cidrs`, migration `043`) | When non-empty, verified **at SSO launch** (not catalog listing). Client IP (`CF-Connecting-IP` / `X-Forwarded-For`) must match a CIDR, exact IP, or trailing-dot prefix. Empty/null = unrestricted. Denied launches show an HTML page: “Unrestricted IP — application access denied.” |

Policy-check errors **deny** access (fail closed). New SAML apps default to `entitlement_rule.all_active = false` and are mirrored as `RESTRICTED` on create (migration `040` backfills existing rows).

**IGA Request Access (JIT) for SAML SSO:** Connected SAML apps use Application Access Policy grants for launch — not directory `user_entitlements`.

| Path | Behavior |
|---|---|
| **Admin assigns** (Access Policy → USER / GROUP / TAG_GROUP) | User sees the app under **All Applications** and launches SSO. **No Request Access** — assigned apps are excluded from the JIT catalog and submit is rejected. |
| **Allow all users** (Assign Access → All users) | Every ACTIVE user sees and launches the app; no per-user/group assignment. Shown in Active Assignments as `ALL_USERS`; Restrict turns it off. Excluded from JIT catalog (treated like assigned). |
| **Self-service JIT** | On register, SP is mirrored, default workflow (MANAGER → ADMIN) is created, `requestable = 1`. User requests once → approval → `fulfillAppAccessRequest` grant → same as assigned. Pending requests also hide the app from the catalog (no re-request). |
| **Existing apps** | **Enable Request Access** / **Enable all** on Applications → SAML, or `POST …/enable-request-access[-all]`. |

Directory harvest (AD/Google groups) is inventory only and is **not** listed on Request Access.

Apps can be registered:
- Via UI: **Admin Central → SAML Applications → Register new SAML application** (super admin only)
- Via internal API: `POST /api/internal/saml` with `X-Internal-Token`

### 6.3 Assertion log

Every assertion issued is recorded in `saml_assertion_log` (sp_id, emp_id, binding, ts). Used by **Audit Logs → SSO assertions**.

### 6.4a OIDC / OAuth 2.0 Authorization Server (OP) — live

This IdP is also an OpenID Provider. Relying parties register in `oidc_clients` (Admin → Applications → OIDC / OAuth). Signing keys reuse the SAML RSA key when present; otherwise an auto-generated key is persisted under `OIDC_KEY_DIR` / `SAML_KEY_DIR`.

| Endpoint | Purpose |
|---|---|
| `GET /.well-known/openid-configuration` | Discovery document |
| `GET /.well-known/jwks.json` | Public JWKS (RS256) |
| `GET /oauth/launch/:slug` | Portal tile → SP OAuth login URL (e.g. Grafana `/login/generic_oauth` or PMM `/graph/login/generic_oauth`), then SP-initiated `/oauth/authorize` with PKCE |
| `GET /oauth/authorize` | Authorization Code + **S256 PKCE**; unauthenticated users → login → `/oauth/resume/:id` |
| `GET /oauth/resume/:pendingId` | Resume authorize after portal sign-in |
| `POST /oauth/token` | `authorization_code` and `refresh_token` grants; issues JWT access + ID tokens |
| `GET\|POST /oauth/userinfo` | Bearer access-token claims |

**Discovery hardening:** `code_challenge_methods_supported` is **`S256` only** (plain PKCE rejected). `token_endpoint_auth_methods_supported` advertises `client_secret_basic` and `client_secret_post` only. Registered **PUBLIC** clients still use `token_endpoint_auth_method=none` with **mandatory S256 PKCE** (not advertised in discovery).

**Admin registry:** `GET/POST/PUT/DELETE /api/admin/oidc-clients`, `POST …/rotate-secret`, `PUT/DELETE …/scim-config` (module: `authentication` / `applications`). Secrets are bcrypt-hashed; plaintext shown once on create/rotate. Optional **outbound SCIM** on the mirrored catalog app creates/deactivates SaaS users when Application Access Policy grants change (same engine as SAML SCIM). Auth codes and refresh tokens are hashed in `oauth_tokens`; access/ID tokens are short-lived JWTs (not stored).

**Group release (optional, migration `072`):** per OIDC client, `release_groups` adds a string-array claim (default name `groups`) to ID token, access token, and UserInfo when `openid` is in scope. Same identity-group source as SAML (`src/services/idp-group-release.ts`). Discovery advertises scope `groups` and claim `groups`.

### 6.4 Pre-seeded SAML applications

| Application | Slug | Entity ID | ACS URL | Notes |
|---|---|---|---|---|
| **Zoho Mail** | `zoho-mail` | `zoho.com` | `https://accounts.zoho.in/signin/samlsp` | Seeded in migration `004_seed_zoho_mail_saml_app.sql`; policy-gated in `017_zoho_policy_gated_access.sql` (`visibility = RESTRICTED`, `entitlement_rule.all_active = false`). Grant access via **Application Access Policy** before users see the tile. After the IdP signing keys are present in `.env`, paste the metadata at `/saml/metadata` into Zoho's SAML configuration. |

Add more apps via **Admin Central → SAML Applications → Register new SAML application** or `POST /api/internal/saml`.

---

## 7. Database & migrations

### 7.1 Migration system

- Folder: `migrations/NNN_name.sql`
- Runner: `src/db/migrate.ts` (`runMigrations()`).
- **Boot (default):** `src/index.ts` calls `maybeRunBootMigrations()` before listening — applies **pending** migrations only. Files already recorded in `lilg_schema_migrations` are **skipped**. Then **`repairSchemaDrift()`** runs always (even when `SKIP_MIGRATIONS_ON_BOOT=true`) to heal known column drift.
- **K8s / Multiverse:** default `SKIP_MIGRATIONS_ON_BOOT=false` so API pods migrate on boot. Safe with multiple replicas via MySQL `GET_LOCK('lilg_migrations', 120)`. Optional Helm Job (`charts/lilg` `migrations.job: true`) can own schema exclusively when set; then pods get `SKIP_MIGRATIONS_ON_BOOT=true` and the Job runs `node dist/db/migrate-cli.js`.
- **Advisory lock:** concurrent boot/Job callers serialize; losers wait, then see an up-to-date tracking table and skip.
- Tracking: `lilg_schema_migrations(name, checksum, applied_at, duration_ms)`.
- Each file is executed as a single multi-statement batch (the runner opens a connection with `multipleStatements: true`).
- Compatibility fallback: migrations that contain `ADD COLUMN IF NOT EXISTS` or `CREATE INDEX IF NOT EXISTS` are applied statement-by-statement up front (no failed batch first). The runner emulates `IF NOT EXISTS` via `information_schema` checks before each DDL statement. Other migration files still run as a single batch.
- Checksum mismatch: if a migration file changes after apply but uses `information_schema` idempotent DDL, the runner **re-applies** it and updates the tracking row (safe no-op when schema is already correct).
- Schema drift heal: on every boot, already-applied idempotent migrations are **re-run** (no-op when DDL is present; adds missing columns/indexes when a tracking row exists without matching schema).
- Files are applied in lexicographic order; already-applied files are skipped.
- A checksum mismatch (file was edited after apply) logs a warning but does **not** fail startup.
- A failed migration aborts startup (`process.exit(1)`) when migrations run on boot; the CLI exits `1` for Job failure.

To add a new migration:

```bash
# 1. Add migrations/003_my_change.sql with idempotent DDL
# 2. Deploy / restart the API; pending migrations apply on boot
#    (already-applied names in lilg_schema_migrations are skipped)
```

### 7.2 Tables (current)

#### Identity core (live)

| Table | Purpose |
|---|---|
| `employees` | Master record from HRMS — primary identity |
| `identity_links` | **(009)** External system → employee mapping (AD, Google, Zoho, …) — used by Universal Directory and connector sync |
| `local_accounts` | Email/password admin accounts |
| `local_password_history` | Password change history |
| `mfa_secrets` | TOTP secret + hashed backup codes |
| `mfa_group_policies` | **(038)** Per-group allowed MFA methods + optional enforce |
| `auth_attempts` | Every login attempt (forensics) |
| `lilg_sessions` | Issued sessions |
| `lilg_schema_migrations` | Migration tracking |

#### SSO / Access Management

| Table | Purpose |
|---|---|
| `saml_service_providers` | Legacy SAML SP registry (live) |
| `saml_assertion_log` | Issued SAML assertions audit (live) |
| `applications` | **(003)** Protocol-agnostic application catalog; **(043)** `allowed_cidrs` IP allowlist for SSO |
| `app_protocol_configs` | **(003)** Per-application protocol bindings (SAML / OIDC / SCIM …) |
| `oidc_clients` | **(003, 007, 010)** Registered OIDC RP clients — `name`, `token_endpoint_auth_method` (010 idempotent backfill/rename when 007 partially applied) |
| `oauth_tokens` | **(003)** Refresh / authorization-code token store |
| `webauthn_credentials` | **(003)** Passkeys (routes pending) |

#### IGA core

| Table | Purpose |
|---|---|
| `connectors` | **(003)** Pluggable target-system adapters |
| `connector_runs` | **(003)** Sync / reconcile / provision job history |
| `entitlements` | **(003)** Granular permissions (roles / groups / licences) |
| `user_entitlements` | **(003)** Active entitlement assignments — heart of governance |
| `business_roles` | **(003)** Bundled role definitions |
| `role_entitlements` | **(003)** Role → entitlement bundle mapping |
| `user_roles` | **(003)** Role assignments |
| `access_requests` | **(003)** Self-service access requests — `item_type` includes `APP_ACCESS` (013) |
| `access_request_approvals` | **(003)** Multi-level approval chain |
| `tag_groups` | **(013)** Tag-based groups for application access policy |
| `tag_group_members` | **(013)** Membership in tag groups |
| `app_access_assignments` | **(013, 018)** User, identity-group (`GROUP`), or tag-group (`TAG_GROUP`) grants to applications |
| `app_group_access_workflows` | **(013)** Configurable approval chains for group access requests |
| `app_access_audit_log` | **(013)** Audit trail for assignments, requests, approvals, provisioning, revocations |
| `app_provision_log` | **(064)** Application SCIM / IdP provision & deprovision endpoint audit |
| `access_review_campaigns` | **(003)** Quarterly certification campaigns |
| `access_review_items` | **(003)** Items routed to a reviewer in a campaign |
| `sod_policies` | **(003)** Segregation-of-Duties rules (toxic combinations) |
| `sod_violations` | **(003)** Detected SoD violations |
| `risk_scores` | **(003)** Per-identity risk score |
| `login_risk_events` | **(003)** Per-login risk evaluations |

#### Existing lifecycle / governance / async

| Table | Purpose |
|---|---|
| `audit_log` | Tamper-evident hash-chained audit trail |
| `adapter_outbox` | **(060)** Outbox pattern for downstream sync (Google / Zoho / AD adapter ops) |
| `attendance_events`, `leave_records` | HRMS-driven lifecycle inputs |
| `abac_policies`, `role_bindings` | Legacy authorization model (will fold into `business_roles` + `entitlements`) |
| `workflow_definitions` | **(007)** Workflow library definitions (`steps_json`, `trigger_event`) — backs `/api/admin/workflows` |
| `workflow_runs` | **(028)** Execution history for workflow_definitions (status, step progress, errors) |
| `attendance_iga_config` | **(029, 030, 052)** Named revoke policies (not singleton): `name`/`slug`, `employee_scope` JSON (`departments[]` + `employment_types[]`; empty = all), per-policy source (REST API / SFTP / BOTH / file upload), schedule, cutoff, approval, connector actions. Row `id=1` is **Default** (undeletable). |
| `attendance_iga_rules` | **(029, 052)** Configurable rules A–H per `config_id` (`uk_att_rule_config_key`) |
| `attendance_iga_exclusions` | **(029, 052)** VIP / department / employee exclusions per `config_id` |
| `attendance_iga_import_runs` | **(029, 052)** Import run metadata + aggregate counters; `config_id` ties run to policy |
| `attendance_iga_staging` | **(029)** Temporary validated attendance rows per import run |
| `attendance_iga_evaluations` | **(029)** Rule engine output per employee per run |
| `attendance_iga_approvals` | **(029)** Optional approval queue (approve / reject / skip) before execution |
| `attendance_iga_executions` | **(029)** SSO actions taken + rollback snapshot JSON |
| `attendance_iga_rollback_log` | **(029)** Admin rollback audit trail |
| `event_triggers` | **(006)** Webhook / Slack / email subscriptions fired on platform events |
| `compliance_reports` | **(003)** Generated SOX / GDPR / HIPAA reports |
| `radius_clients` | **(044)** RADIUS NAS clients (VPN/wireless/switch); shared secret AES-GCM sealed |
| `radius_auth_policies` | **(044)** Group / MFA / reply-attribute policies for RADIUS Accept |
| `vpn_profiles` | **(044)** VPN gateway catalog (AnyConnect, GlobalProtect, FortiClient, …) |
| `radius_auth_log` | **(044)** RADIUS Accept/Reject audit trail |
| `notifications` | **(003, 011, 049, 050)** Outbox — UUID `id`, service columns, legacy `recipient`/`template`/`payload` nullable; MFA Email OTP uses transactional send + audit (code not stored) |
| `general_settings` | **(006, 012, 021, 070, 071)** Singleton operational settings (login toggles, maintenance mode, portal TLS certs, Google OIDC GUI overrides, `skip_suspend_if_active_elsewhere`, `deprovision_after_minutes` auto-deprovision grace) |
| `user_vault_entries` | **(051)** Personal credential vault — owner-scoped (`emp_id`); AES-256-GCM sealed secrets; separate from PAM `credential_vault_entries` |

> The legacy `src/db/schema.sql` is **still present** for reference; it is NOT applied automatically — the `migrations/` folder is authoritative.

---

## 8. API surface

### 8.1 Public (no auth)

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/healthz` | Liveness |
| `GET` | `/readyz` | Readiness (DB + Redis) |
| `GET` | `/metrics` | Prometheus metrics |
| `GET` | `/api/public/branding` | Login branding (org name, logo, favicon, accent, hero copy, optional bg / custom CSS) — no auth |
| `GET` | `/api/public/branding/logo` | Uploaded logo image bytes (404 if none) — no auth |
| `GET` | `/api/public/apps/:appId/icon` | Uploaded application icon bytes (404 if none) — no auth |

### 8.2 Auth

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/auth/local/login` | Local password (returns session OR MFA challenge OR enroll challenge) |
| `POST` | `/auth/local/login/mfa-verify` | Submit TOTP / backup code |
| `POST` | `/auth/local/login/mfa-enroll` | Start TOTP enrollment during login (QR + secret; no session) |
| `POST` | `/auth/local/login/mfa-enroll/confirm` | Confirm TOTP during login → enable MFA + issue session |
| `POST` | `/auth/local/login/mfa-enroll/defer` | Defer enrollment **only while grace remains** — issues session; after grace ends returns `403 MFA_GRACE_EXPIRED` (must enroll) |
| `GET`  | `/auth/google` `/auth/google/callback` | Google Workspace OIDC |
| `POST` | `/auth/logout` | End current session |
| `GET`  | `/auth/zoho` `/auth/zoho/callback` | **Removed** — returns HTTP 410 Gone (Zoho Mail is now a SAML SP) |

### 8.3 Self-service (auth required)

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/me` | Current user + capabilities |
| `PUT` | `/api/me/password` | Change own password |
| `GET` | `/api/me/sessions` | List own active sessions (IP, device, location) |
| `DELETE` | `/api/me/sessions/:id` | Revoke a session |
| `GET` | `/api/me/mfa` | MFA status |
| `POST` | `/api/me/mfa/enroll` | Start TOTP enrollment (returns QR) |
| `POST` | `/api/me/mfa/confirm` | Verify code → enable MFA |
| `POST` | `/api/me/mfa/disable` | Disable MFA |
| `POST` | `/api/me/mfa/regenerate-codes` | New backup codes |
| `GET` | `/api/me/vault` | List own personal vault entries (metadata only) |
| `POST` | `/api/me/vault` | Create personal vault entry (secret sealed AES-GCM) |
| `PUT` | `/api/me/vault/:id` | Update own entry (optional re-seal) |
| `DELETE` | `/api/me/vault/:id` | Delete own entry |
| `POST` | `/api/me/vault/:id/reveal` | Decrypt own secret once + audit `USER_VAULT_REVEAL` |
| `GET` | `/api/apps` | SAML apps the user may launch (policy grants + entitlement rules; see §6.2) |

### 8.4 Admin (ADMIN / SUPER_ADMIN)

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/admin/dashboard` | Aggregate stats |
| `GET` | `/api/admin/users` | Paginated employee list (`q` = name / email / emp id / AD id / `@domain`; state; identity source). Email queries match local-part variants. By default returns only portal-accessible users (`ACTIVE`, `REACTIVATED`); pass `includeInactive=1` or `state=SUSPENDED` to include suspended accounts |
| `GET` | `/api/admin/users/:empId` | Full profile: employee, identity links, sessions, password writeback log |
| `POST` | `/api/admin/users/local` | Create local employee + password account |
| `PATCH` | `/api/admin/users/:empId/role` | Assign/revoke portal administrator access (`local_accounts` only; does not change job designation) |
| `PUT` | `/api/admin/users/:empId/profile` | Manual edit of directory profile attrs (dept, employee ID, designation, …) |
| `GET` | `/api/admin/users/:empId/mfa` | Admin MFA status for a specific user |
| `POST` | `/api/admin/users/:empId/mfa/enroll` | Start user MFA enrollment (returns QR + secret) |
| `POST` | `/api/admin/users/:empId/mfa/confirm` | Confirm user MFA with 6-digit code |
| `POST` | `/api/admin/users/:empId/mfa/disable` | Disable MFA for a user |
| `POST` | `/api/admin/users/:empId/mfa/reset` | Reset MFA — clear secrets + grace; optionally re-enforce (`enforce` body, default true) |
| `POST` | `/api/admin/users/:empId/mfa/regenerate-codes` | Regenerate user MFA backup codes |
| `POST` | `/api/admin/users/:empId/mfa/enforce` | Set/clear per-user MFA enforcement |
| `GET` | `/api/admin/users/mfa-policy` | Read global MFA policy |
| `POST` | `/api/admin/users/mfa-policy` | Update global MFA policy (`global_enforce`, `enforce_for_admins`, `grace_period_hours`, `remember_device_hours`, `excluded_group_ids`, `allowed_methods`) |
| `GET` | `/api/admin/users/mfa-group-policies` | List per-group MFA method policies |
| `POST` | `/api/admin/users/mfa-group-policies` | Create group MFA policy (`groupId`, `allowedMethods`, `enforce`, `active`) |
| `PUT` | `/api/admin/users/mfa-group-policies/:id` | Update group MFA policy |
| `DELETE` | `/api/admin/users/mfa-group-policies/:id` | Delete group MFA policy |
| `GET` | `/api/admin/users/mfa-delivery-status` | Email/SMS OTP delivery config for Admin GUI (no secrets; `hasSmtpPass` / `hasSmsApiKey`) |
| `PUT` | `/api/admin/users/mfa-delivery` | Save SMTP + SMS gateway settings into `general_settings` (GUI takes precedence over env) |
| `POST` | `/api/admin/users/mfa-delivery/test` | Send test email using current SMTP/API settings (defaults to admin's `email_corp`) |
| `POST` | `/api/admin/users/:empId/reset-password` | Admin password reset with AD/Google writeback |
| `POST` | `/api/admin/users/:empId/link-identity` | Attach an external identity link |
| `DELETE` | `/api/admin/users/:empId/identity-links/:linkId` | Remove an identity link |
| `POST` | `/api/admin/bulk-users/batch` | Bulk create/update employees and add to local groups (max 500 rows per request; clients chunk up to 100,000 total) |
| `GET` | `/api/admin/bulk-users/template` | CSV template for bulk import |
| `POST` | `/api/admin/bulk-users/validate` | Dry-run validation + preview |
| `POST` | `/api/admin/bulk-users/import` | Alias of `/batch` with import report CSV |
| `GET` | `/api/admin/bulk-passwords/template` | CSV template for bulk password update (`email`, `new_password`) |
| `POST` | `/api/admin/bulk-passwords/validate` | Dry-run validation for bulk password CSV rows |
| `POST` | `/api/admin/bulk-passwords/batch` | Apply password updates with local + AD/Google writeback (max 500 rows per request) |
| `GET` | `/api/admin/users/export` | CSV export of directory users matching list filters (`q`, `source`, `state` / `includeInactive=1`, department/manager/location/type). Columns include **`state`** (`ilg_state`) and **`sources`**. Max 100,000 rows. |
| `POST` | `/api/admin/users/bulk-action` | Bulk enable/disable/delete/reset/assign/welcome |
| `POST` | `/api/admin/users/bulk-enable-by-email` | Enable already-present users by `email_corp` (body `{ emails: string[] }`, max 5000). Does not create users. Returns per-email `enabled` / `already_enabled` / `not_found` / `failed`. FSM: suspended → `REACTIVATED` → `ACTIVE`; `DEPROVISIONED` → `REACTIVATED` → `ACTIVE`; `DEPARTED` → `ACTIVE`. |
| `GET/PUT` | `/api/admin/directory/google/attr-maps` | Google → local attribute mapping |
| `GET/PUT` | `/api/admin/directory/google/sync-settings` | Per-attribute sync toggles + frequency; also reads/writes `general_settings.skip_suspend_if_active_elsewhere` (do not portal-suspend when another directory link is still ACTIVE) |
| `POST` | `/api/admin/directory/google/sync-now` | Synchronous incremental Google sync |
| `POST` | `/api/admin/directory/google/full-sync` | Full Google directory resync |
| `GET` | `/api/admin/directory/google/logs` | Sync runs + directory audit |
| `GET`/`POST`/`DELETE` | `/api/admin/local-users[/:id]` | Local admin CRUD (**SUPER_ADMIN** session; includes `/status`) |
| `GET` | `/auth/local/bootstrap-status` | Public boolean `{ bootstrapEnabled }` only (no admin count) |
| `POST` | `/auth/local/bootstrap` | First SUPER_ADMIN via `LOCAL_BOOTSTRAP_TOKEN` (rate-limited) |
| `GET`/`POST`/`PUT`/`DELETE` | `/api/admin/saml-apps[/:id]` | SAML SP registry (incl. attribute_map, NameID field, signing toggles; `POST` accepts optional `provisioning` + `scimConfig` for outbound SCIM; list includes `request_access` JIT flag, `scim_configured`, `scim_token_stored`, `scim_base_url`; `PUT /:id/scim-config` updates SCIM token on existing apps; `DELETE /:id/scim-config` disables SCIM) |
| `POST`/`DELETE` | `/api/admin/saml-apps/:id/icon` | Upload / remove portal tile icon (PNG/JPEG/WebP/GIF ≤400 KB; stored on linked `applications` row) |
| `POST` | `/api/admin/saml-apps/:id/enable-request-access` | Enable IGA JIT for one SAML SP (mirror + default workflow + `requestable`) |
| `POST` | `/api/admin/saml-apps/enable-request-access-all` | Enable IGA JIT for every active SAML SP |
| `GET`/`POST`/`PATCH`/`DELETE` | `/api/admin/app-discovery[/:id]` | App Discovery inventory (`discovered_apps`) |
| `GET` | `/api/admin/app-discovery/stats` | Discovery counters (new / high-risk / sanctioned) |
| `POST` | `/api/admin/app-discovery/scan` | Clean noise, reconcile catalog, ingest `browser_app_signals` |
| `POST` | `/api/admin/app-discovery/:id/promote` | Promote finding into `applications` catalog |
| `POST` | `/api/me/browser-app-signals` | Portal or history-extension reports domains (up to 200; optional `hitCount`) |
| `GET` | `/extension/app-discovery.zip` | Authenticated download of Chrome/Edge App Discovery extension package |
| `GET` | `/api/admin/saml-apps/attribute-fields` | Mappable employee fields + default attribute map |
| `GET` | `/saml/metadata` | IdP metadata XML (ADMIN+ session) |
| `POST` | `/api/admin/saml-apps/parse-metadata` | Parse uploaded SP metadata XML → entity ID, ACS, SLO, NameID format |
| `GET`/`PUT` | `/api/admin/general-settings/google-oidc` | Read/update Google inbound OIDC credentials (SUPER_ADMIN) |
| `GET`/`POST`/`PUT`/`DELETE` | `/api/admin/oidc-clients[/:id]` | OIDC RP client registry (redirect URIs, scopes, grants, rotate secret; list/detail include `scim_configured` / `scim_base_url`) |
| `PUT`/`DELETE` | `/api/admin/oidc-clients/:id/scim-config` | Outbound SCIM provisioning for the mirrored catalog app (create/deactivate on access grant/revoke) |
| `POST`/`DELETE` | `/api/admin/oidc-clients/:id/icon` | Upload / remove portal tile icon for the linked catalog app |
| `GET` | `/.well-known/openid-configuration` | OIDC discovery (public) |
| `GET` | `/.well-known/jwks.json` | OIDC JWKS (public) |
| `GET` | `/oauth/authorize` `/oauth/resume/:id` | OIDC authorize + login resume |
| `POST` | `/oauth/token` | OIDC token endpoint |
| `GET`/`POST` | `/oauth/userinfo` | OIDC UserInfo |
| `GET` | `/api/admin/audit/saml` | SSO assertion log (`from`/`to`/`q`/`app`/`binding`/`limit`/`offset`; `export=csv`) |
| `GET` | `/api/admin/audit/system` | Tamper-evident `audit_log` (`from`/`to`/`q`/`actor`/`action`; `export=csv`) |
| `GET` | `/api/admin/audit/auth-attempts` | Login forensics from `auth_attempts` (`from`/`to`/`q`/`ip`/`success`/`reason`; `export=csv`) |
| `GET` | `/api/admin/audit/sessions` | Portal session audit from `idp_sessions` (`from`/`to`/`q`/`ip`/`status`/`iss`; `export=csv`) |
| `POST` | `/api/admin/audit/sessions/:id/revoke` | Admin force-logout (sets `revoked_at`, clears Redis) |
| `GET` | `/api/admin/audit/integrity` | Verify `audit_log` hash chain |
| `GET` | `/api/admin/audit/summary` | Compliance counters for a date window (includes sessions created / active) |
| `GET` | `/api/admin/audit/app-provisioning` | Application user provision/deprovision log (`from`/`to`/`q`/`app`/`action`/`status`; `export=csv`) |
| `GET` | `/api/admin/audit/user-activation` | Portal user activation/deactivation log from `lifecycle_events` + FSM (`from`/`to`/`q`/`kind`/`eventType`; `export=csv`) |
| `GET`/`POST`/`PUT`/`DELETE` | `/api/admin/radius/clients[/:id]` | RADIUS NAS clients (shared secret sealed at rest) |
| `POST` | `/api/admin/radius/clients/:id/reveal-secret` | Reveal shared secret for FreeRADIUS config |
| `GET`/`POST`/`PUT`/`DELETE` | `/api/admin/radius/policies[/:id]` | RADIUS auth policies (groups, MFA, reply attrs) |
| `GET`/`POST`/`PUT`/`DELETE` | `/api/admin/radius/vpn-profiles[/:id]` | VPN profile catalog (AnyConnect / GlobalProtect / …) |
| `GET` | `/api/admin/radius/logs` | RADIUS accept/reject audit |
| `GET` | `/api/admin/radius/overview` | Client/policy/VPN counts + UDP status |
| `POST` | `/api/admin/radius/test-auth` | Admin test of the RADIUS auth path |
| `GET`/`POST`/`PUT`/`DELETE` | `/api/admin/birthright[/:id]` | Birthright entitlement rules (`birthright_rule` JSON) |
| `GET` | `/api/admin/birthright/dry-run` | Sample users who would receive new grants |
| `POST` | `/api/admin/birthright/run` | Reconcile birthright for all ACTIVE employees |
| `GET`/`POST`/`PUT`/`DELETE` | `/api/admin/pam/vault[/:id]` | Credential vault (SUPER_ADMIN; secrets AES-GCM) |
| `POST` | `/api/admin/pam/vault/:id/checkout` | Reveal secret once + audit |
| `GET`/`POST`/`PUT`/`DELETE` | `/api/admin/pam/resources[/:id]` | Privileged resource inventory |
| `GET`/`POST` | `/api/admin/pam/sessions[/:id/terminate]` | Session inventory + terminate |
| `GET`/`POST`/`DELETE` | `/api/admin/pam/system-users[/:id]` | Service / shared accounts |
| `POST` | `/api/internal/radius/authenticate` | FreeRADIUS `rlm_rest` / AAA agent (X-Internal-Token) |
| `GET` | `/api/internal/radius/health` | RADIUS module health |
| `POST` | `/api/internal/ad-connector/heartbeat` | On-prem AD agent heartbeat (X-Connector-Id + X-Agent-Token) |
| `GET` | `/api/internal/ad-connector/jobs/next` | Poll next pending sync job for this connector |
| `POST` | `/api/internal/ad-connector/jobs/:runId/claim` | Agent claims a queued sync run |
| `POST` | `/api/internal/ad-connector/jobs/:runId/inbound` | Agent posts AD user directory snapshot |
| `GET` | `/api/internal/ad-connector/jobs/:runId/outbound-plan` | IdP returns provision/disable/enable actions |
| `POST` | `/api/internal/ad-connector/jobs/:runId/outbound` | Agent reports outbound LDAP results |
| `POST` | `/api/internal/ad-connector/jobs/:runId/groups` | Agent posts AD group membership snapshot |
| `POST` | `/api/internal/ad-connector/jobs/:runId/complete` | Finalize connector run |
| `GET` | `/api/internal/ad-connector/health` | AD agent API health |
| `GET` | `/api/iga/connectors/ad-agent-package.zip` | Download on-prem AD agent ZIP (admin; includes README) |
| `GET` | `/api/admin/reports/overview` | Enterprise Reports Hub KPIs + 30d trends (logins / SSO / failures) |
| `GET` | `/api/admin/reports/access-inventory` | Who-has-what (apps, roles, entitlements); `export=csv` |
| `GET` | `/api/admin/reports/mfa-coverage` | MFA enrollment posture for active users; `export=csv` |
| `GET` | `/api/admin/reports/lifecycle` | Joiner/mover/leaver lifecycle events; `export=csv` |
| `GET` | `/api/admin/reports/access-requests` | Access request volume + SLA breaches; `export=csv` |
| `GET` | `/api/admin/reports/certifications` | Certification campaign completion; `export=csv` |
| `GET` | `/api/admin/reports/sod` | SoD violations report; `export=csv` |
| `GET` | `/api/admin/reports/app-access-changes` | App access policy audit trail; `export=csv` |
| `GET`/`POST` | `/api/iga/reports` | List / generate compliance evidence snapshots |
| `GET` | `/api/iga/reports/:id` | Fetch snapshot; `export=json` downloads evidence |
| `GET` | `/api/admin/app-access-policy/summary` | Assignment / workflow / audit counts |
| `GET` | `/api/admin/app-access-policy/applications` | Assignable apps (IGA catalog + auto-mirrored SAML SPs; includes `allowed_cidrs`) |
| `PUT` | `/api/admin/app-access-policy/applications/:id/ip-policy` | Set per-app IP/CIDR allowlist (`allowedCidrs`) |
| `PUT` | `/api/admin/app-access-policy/applications/:id/allow-all-users` | Toggle open access for all ACTIVE users (`allowAllUsers`) |
| `GET`/`POST` | `/api/admin/app-access-policy/tag-groups[/:id]` | Tag group CRUD |
| `POST`/`DELETE` | `/api/admin/app-access-policy/tag-groups/:id/members[/:empId]` | Tag group membership |
| `GET`/`POST`/`PUT`/`DELETE` | `/api/admin/groups[/:id]` | Identity directory groups (local + synced) |
| `GET` | `/api/admin/groups/departments` | Distinct `dept_id` values for dynamic group rules |
| `GET` | `/api/admin/groups/email-domains` | Distinct corporate email domains for dynamic group rules |
| `POST` | `/api/admin/groups/reconcile` | Reconcile all local DYNAMIC groups |
| `POST` | `/api/admin/groups/:id/reconcile` | Reconcile one DYNAMIC group from `rule_json` |
| `POST`/`DELETE` | `/api/admin/groups/:id/members[/:empId]` | Add/remove member on **local STATIC** groups (accepts email, `employee_number`, or `emp_id`) |
| `GET` | `/api/admin/groups/members/csv-template` | CSV template for bulk add/remove (`email,employee_id`) |
| `POST` | `/api/admin/groups/:id/members/bulk` | Bulk add/remove on a **local** group (`{ members[] }` or `{ csvText }`, `action: add\|remove`, max 500) |
| `POST` | `/api/admin/groups/sync` | Pull groups/members from Google / AD connectors |
| `GET`/`POST`/`PUT`/`DELETE` | `/api/admin/app-access-policy/assignments[/:id]` | User, identity-group, or tag-group application grants |
| `GET`/`POST`/`PUT`/`DELETE` | `/api/admin/app-access-policy/workflows[/:id]` | JIT / Request Access workflows (approval chain, requester groups, `requestable`) |
| `GET` | `/api/iga/requestable-applications` | JIT catalog for the signed-in user (requestable + eligible + not already granted) |
| `GET` | `/api/admin/app-access-policy/audit` | Application access policy audit log |
| `GET`/`POST`/`PUT`/`DELETE` | `/api/admin/workflows/definitions[/:id]` | Workflow library CRUD (trigger event + ordered steps) |
| `GET` | `/api/admin/workflows/runs` | Workflow execution history |
| `GET`/`POST`/`PUT`/`DELETE` | `/api/admin/workflows/triggers[/:id]` | Event trigger CRUD (webhook / Slack / email on platform events) |
| `GET` | `/api/admin/attendance-iga/configs` | List Attendance IGA revoke policies |
| `POST` | `/api/admin/attendance-iga/configs` | Create policy (`name`, optional `cloneFromId`, optional `employee_scope`) |
| `DELETE` | `/api/admin/attendance-iga/configs/:id` | Delete policy (id=1 Default forbidden); drops its rules/exclusions |
| `GET` | `/api/admin/attendance-iga/dashboard?configId=` | Dashboard stats for one policy |
| `GET`/`PUT` | `/api/admin/attendance-iga/config?configId=` | Read/update source, scope, schedule, approval, notifications |
| `GET`/`PUT` | `/api/admin/attendance-iga/rules[/:id]?configId=` | List/update rule definitions (A–H) for a policy |
| `GET`/`POST`/`DELETE` | `/api/admin/attendance-iga/exclusions[/:id]?configId=` | VIP / department / employee exclusions (per policy) |
| `GET`/`POST`/`DELETE` | `/api/admin/attendance-iga/global-exclusions[/:id]` | Global email exclusion list (all policies — skip suspend/disable) |
| `POST` | `/api/admin/attendance-iga/global-exclusions/import` | Bulk import exclusions from CSV (`email` column or one email per line) |
| `GET` | `/api/admin/attendance-iga/imports[/:id/staging]?configId=` | Import run history + staging rows |
| `POST` | `/api/admin/attendance-iga/run` | Manual pipeline run (`configId`, REST API / SFTP / CSV / evaluate-only) |
| `GET`/`POST` | `/api/admin/attendance-iga/approvals[/:id/decision]` | Pending approvals; approve / reject / skip |
| `GET`/`POST` | `/api/admin/attendance-iga/executions[…]?configId=` | Execution audit: filters (`q`,`status`,`rule`,`rolledBack`,`action`,`from`,`to`,`importRunId`), date `groups[]`, recent `jobs[]` (pending/rolled counts), `export=csv` (includes `execution_id` + `email`), failure detail, policy/exceptions; single/`bulk-rollback` (ids / empIds / emails / csv, max 2000); `POST …/rollback-matching` (confirm + same filters); `POST …/rollback-job` (confirm + `importRunId`, complete job undo); pipeline refuses runs when policy `enabled=0` |
| `GET` | `/api/admin/attendance-iga/rollbacks` | Rollback history |

### 8.5 IGA + multi-protocol AM (live read APIs; write paths return 501 until service layer ships)

| Method | Path | Purpose |
|---|---|---|
| `GET`/`POST` | `/api/iga/applications[/:id]` | Protocol-agnostic application catalog |
| `PUT` | `/api/iga/applications/:id` | Update application metadata (ADMIN+) |
| `DELETE` | `/api/iga/applications/:id` | Remove application (SUPER_ADMIN) |
| `GET` | `/api/iga/connectors` | Target-system connectors |
| `POST` | `/api/iga/connectors` | Register connector |
| `GET` | `/api/iga/connectors/:id/runs` | Connector run history |
| `GET` | `/api/iga/connectors/:id/runs/:runId` | Single run status — polled by the console while a sync is in flight |
| `GET` | `/api/iga/connectors/:id/runs/:runId/export` | CSV export of per-user sync results (OK / FAILED) for a run |
| `POST` | `/api/iga/connectors/:id/sync` | Trigger sync / outbound provision (AD, LDAP, GOOGLE, GOOGLE_WORKSPACE); body `{ runType: 'FULL_SYNC' \| 'INCREMENTAL' }` |
| `POST` | `/api/admin/users/:empId/resync-directory` | Re-read one employee from **AD + Google Workspace**; applies portal suspend when the source account is disabled/suspended; deprovisions when no configured directory still holds the account (body `{ allowRemoval: false }` to probe only) |
| `POST` | `/api/admin/users/reconcile-directory-suspend` | Suspend portal users who are still `ACTIVE`/`REACTIVATED` but have no `ACTIVE` AD/Google identity links (optional body `{ empId }` for one user). Runs after directory sync; use to clear dual-directory drift. |
| `POST` | `/api/iga/connectors/:id/harvest-entitlements` | Harvest directory groups into IGA `entitlements` catalog (OIG-style) |
| `GET` | `/api/iga/entitlements[?appId=…]` | Entitlement catalog (any authenticated user — Request Access) |
| `GET` | `/api/iga/entitlements/me` | My current entitlements |
| `GET` | `/api/iga/roles` | Active business roles for Request Access catalog |
| `GET` | `/api/iga/access-requests?scope=mine\|tasks\|all[&status=…]` | List access requests by scope (`all` = ADMIN+; optional status; includes `pending_approvers`) |
| `POST` | `/api/iga/access-requests` | Submit access request (SoD pre-check + approval chain) |
| `POST` | `/api/iga/access-requests/:id/decision` | Approve / reject; `adminOverride: true` for ADMIN/SUPER_ADMIN emergency decide |
| `POST` | `/api/iga/access-requests/:id/fulfill` | ADMIN+ — re-apply grants for APPROVED/FULFILLED requests missing assignments |
| `GET` | `/api/iga/access-reviews` | Active certification campaigns |
| `GET` | `/api/iga/access-reviews/:id/items` | All review items for a campaign (admin) |
| `GET` | `/api/iga/access-reviews/me` | Review items routed to me |
| `POST` | `/api/iga/access-reviews` | Create campaign |
| `POST` | `/api/iga/access-reviews/:id/items/:itemId/decision` | Certify / revoke / exception on a review item |
| `GET` | `/api/iga/sod-policies` | SoD policy registry |
| `GET` | `/api/iga/sod-violations?status=…` | Detected violations |
| `POST` | `/api/iga/sod-violations/:id/remediate` | Mark an open SoD violation as RESOLVED |
| `GET` | `/api/iga/risk/dashboard` | Top risk identities + 24h counters |
| `GET`/`POST` | `/api/iga/reports` | Compliance evidence archive (generate + list); JSON download via `GET …/:id?export=json` |

### 8.5 Internal (X-Internal-Token gated)

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/api/internal/saml` | Programmatic SP registration |
| `POST` | `/api/internal/attendance-iga/run` | Attendance IGA pipeline (scheduler / Airflow; body may include `configId`, default 1) |
| `POST` | `/api/internal/risk-scan` | Legacy attendance risk FSM scan — **skipped when any Attendance IGA config is `enabled=1`** |
| `POST` | `/api/internal/ingest/truein` | Legacy Truein ingest into `attendance_events` — prefer Attendance IGA when enabled |
| Various | `/api/internal/*` | Airflow / automation hooks |

**Attendance ownership:** when any Attendance IGA policy is enabled, that pipeline owns Truein/SFTP fetch + suspensions. In-process scheduler ticks every 60s (guarded by Redis `withSchedLock('attendance-iga', …)`) and runs each due enabled policy independently. Keep Airflow on `/attendance-iga/run` (optional `configId`); do not also schedule `/risk-scan` for the same attendance gap policy.

**Directory connector sync:** in-process scheduler ticks every 60s (`withSchedLock('connector-sync', …)`) and runs due connector syncs from `connectors.sync_schedule` (interval presets like `every:15m` or cron). Manual sync remains `POST /api/iga/connectors/:id/sync`, with `runType: 'FULL_SYNC'` for a full re-read (Directory Sources → **Full sync**). Connector must be `CONNECTED`/`ACTIVE` (successful Test Connection). Every manual sync is **asynchronous** — the console polls `connector_runs` via the returned `runId` rather than holding the request open, because a full tenant resync outlives the proxy's gateway timeout.

---

## 9. Frontend (web console)

### 9.1 Files

```
web/
├── index.html        ← single page, loads app.js as ES module
├── css/styles.css    ← enterprise design system (tokens, shell, primitives, .ent-*)
└── js/app.js         ← SPA: router, views, API client
```

**Visual system** — IBM Plex Sans / Mono; cool slate surfaces; dense headers, tables, and KPIs; shared `.ent-*` panel/toolbar primitives (Attendance IGA `.aig-*` remains compatible). Themes: light / dark / midnight / ocean / slate / sand / violet via `data-theme` (`web/js/theme.js`, `localStorage` key `idp_theme`).

### 9.2 Layout

- **Login screen** — always-light page background; white sign-in card with dark readable text. Logo, org name, accent colour, and hero copy come from **Admin → Branding & Login** via `GET /api/public/branding` (default accent `#0f4c81`). **Identity-first flow**: email → password (avatar + "Not you?") → optional MFA verify/enroll. Google SSO on email step.
- **Console** — fixed top primary nav + contextual left sidebar (user or admin mode); content pane uses subtle atmosphere + page-enter motion.
- **Routing** — SPA state is reflected in the URL: `/?v=<route>` (e.g. `users`, `settings`, `applications`) with optional `?tab=<subtab>` (e.g. `sessions`, `prebuilt`, `favs`). A full page refresh restores the same view and sub-tab. Per-page search/filter text is persisted in `sessionStorage` via `persistSearch()` and re-applied on load.
- **Admin → Authentication** — shows Google OIDC status and supports SUPER_ADMIN save of Client ID / Secret / Hosted Domain (or pasted OAuth web-client JSON) into DB overrides.

Layout: a fixed dark **top primary nav** (workspace) + a **left sidebar** that switches by mode:

| Mode | Sidebar | Behaviour |
|---|---|---|
| **End-user** (JumpCloud-style) | My Portal nav: All Applications · Request Access · Approvals (badge) · My Access · **Vault** · Security | Top-nav user buttons hidden; sidebar drives navigation |
| **Admin** (miniOrange-style) | Grouped admin sections (collapsible via ◀/▶ toggle, persisted in `localStorage`) | Visible only when Admin is active |

**Top primary nav** (always visible, modelled on SailPoint IdentityNow)
- **Home** — JumpCloud-style app launcher: search bar, All Apps / Favorites tabs, star-to-favorite (stored in `localStorage`); shows only apps returned by `GET /api/apps` (no catalog merge)
- **Request Center** — browse the catalogue, raise an access request
- **Approvals** — pending approvals + access-review items routed to the user
- **My Access** — current entitlements & roles
- **Vault** — personal credential vault (`/?v=vault`); AES-GCM secrets owned by the signed-in user (`/api/me/vault*`); distinct from admin PAM Credential Vault
- **Admin** — opens admin sidebar (admin / super-admin only)

**Admin sidebar** (modelled on miniOrange PAM admin) — every group is collapsible per-tenant in a future release; today every entry is a feature page with status, summary and capability list.

| Group | Sidebar items |
|---|---|
| **Overview** | Dashboard |
| **Identity** | Users / Identities · Groups (Directory · Tag Groups) · Bulk User Import · Administrators *(SUPER_ADMIN)* · System / Privileged Users *(SUPER_ADMIN / PAM)* · Identity Profiles |
| **Authentication** | SSO Configuration · Strong Auth Methods · Adaptive Auth · Password Policies · **VPN / RADIUS** |
| **Applications** | Applications (tabs: Catalog · SAML · OIDC / OAuth · Pre-built · App Discovery) |
| **Connections** | Directory Sync (Connectors redirects here) |
| **Access Model** | Business Roles · **Entitlements Catalog** (harvested + manual) · Birthright Rules · Application Access Policy |
| **Privileged Access** | Privileged Resources · Privileged Sessions · Credential Vault · System Users — **SUPER_ADMIN only** (PAM AES-GCM vault; no session broker yet). End-user personal vault is under workspace **Vault**, not here. |
| **Identity Governance** | Certifications · Segregation of Duties · Risk · **Attendance IGA** |
| **Workflows** | Workflows (tabs: Definitions · Event Triggers · Run History) · Notifications |
| **Reports** | **Overview** (executive KPIs, trends, report catalog) · **Identity & Access** (access inventory · MFA coverage · lifecycle · access requests · certifications · SoD · app access changes) · Audit & SSO Reports (SSO assertions · System audit · Auth attempts · Sessions · SSO analytics · **App provisioning log** · **User activation & deactivation**) · Compliance Reports (evidence snapshots) — all with filters + CSV where applicable |
| **Settings** | General · Branding & Login · License · Tickets · System Health |

**Merged / redirected routes** (bookmarks still work): `loginCustomization`→`branding`, `connectors`→`directorySync`, `eventTriggers`→`workflowLibrary?tab=triggers`, `appDiscovery`→`applications?tab=discovery`, `ssoReports`→`audit?tab=sso`. Groups also exposes Tag Groups under `/?v=groups&tab=tags`.

**Account** (everyone) — top-right profile dropdown
- Account settings (Profile / Security / Sessions / Two-factor)
- Audit logs (admins)
- SAML metadata link (admins only)
- Sign out

### 9.3 Routing

- `/login` — login form (no auth)
- `/` — console (default landing: admins → Dashboard, others → My Apps)
- `/?v=<view>` — direct deep link to any view (e.g. `/?v=attendanceIga` for Attendance IGA admin console)
- `/?v=<view>&tab=<tab>` — sub-tab deep links (e.g. `/?v=workflowLibrary&tab=triggers`, `/?v=applications&tab=discovery`, `/?v=audit&tab=sso`, `/?v=govReports&tab=mfa`, `/?v=groups&tab=tags`, `/?v=attendanceIga&tab=policy`)

**Attendance IGA admin console** (`/?v=attendanceIga`) — active-policy selector for runs/feeds + tabs: Overview · **Policy** (table list like App Access / Adaptive Auth; **+ New Policy** / Edit open a modal with scope, source, schedule, approval) · **Configuration** (Truein API + SFTP credentials + manual CSV via **Feeds**) · **Global Exclusions** (email list + CSV import — users never suspended by any policy) · Import History · Approvals · **Executions** (default “Not rolled back” so checkboxes appear; sticky Select all / Rollback selected; per-day + **complete job rollback** from import-run cards; CSV / filter matching; shows email) · **Rollbacks** (complete filter-based rollback, CSV import of `execution_id` / `emp_id` / `email`, recent history with email). Each named policy has its own feed credentials and **employee scope** (departments + employment types; empty = all). Pipeline: fetch attendance → staging validation → employee match → **scope filter** → rule evaluation → optional approval → connector actions → audit + rollback.

---

## 10. Configuration (env vars)

| Env var | Required | Default | Purpose |
|---|---|---|---|
| `DB_HOST` / `DB_PORT` / `DB_USER` / `DB_PASSWORD` / `DB_NAME` | yes | — | MySQL (app connection) |
| `MYSQL_ROOT_PASSWORD` / `MYSQL_PASSWORD` | yes (compose) | — | MySQL container bootstrap; `MYSQL_PASSWORD` must match `DB_PASSWORD` |
| `REDIS_URL` | yes | — | Sessions, MFA challenges, rate limits (`idp:rl:*`), scheduler locks (`idp:sched:*`), outbox leader |
| `SKIP_MIGRATIONS_ON_BOOT` | no | `false` | When `"true"`, API skips `runMigrations()` (external Job owns schema). Unset/`false` = apply **pending** migrations on boot; already-applied files are skipped. |
| `SESSION_SECRET` | yes (≥32 chars) | — | HMAC for cookie signing |
| `SESSION_TTL_CORPORATE_HOURS` | no | `8` | Fallback idle/default session TTL when General Settings unavailable |
| `SESSION_TTL_STORE_HOURS` | no | `12` | Reserved (store employment type); corporate path uses General Settings + corporate fallback |
| `COOKIE_SECURE` | no | `true` if `NODE_ENV=production`, else `false` | Force secure cookie. **Set `false` for plain-HTTP dev.** |
| `INTERNAL_TOKEN` | yes (≥16) | — | `X-Internal-Token` for `/api/internal/*` (includes RADIUS REST) |
| `RADIUS_UDP_ENABLED` | no | `false` | Enable in-process UDP RADIUS auth listener (PAP) |
| `RADIUS_UDP_PORT` | no | `1812` | UDP listen port when enabled |
| `RADIUS_UDP_BIND` | no | `0.0.0.0` | Bind address for RADIUS UDP |
| `LOCAL_BOOTSTRAP_TOKEN` | no | — | First-time admin bootstrap (disable after) |
| `MASTER_ADMIN_EMAIL` | recommended | — | Master admin auto-provisioned on startup |
| `MASTER_ADMIN_PASSWORD` | recommended | — | (≥10 chars) |
| `MASTER_ADMIN_FULL_NAME` | no | `Master Administrator` | |
| `PUBLIC_BASE_URL` | yes | — | `http://192.168.24.254:8080` (dev) / `https://idp.lenskart.com` (prod) |
| `SAML_IDP_BASE_URL` | yes for SAML | — | Same as above |
| `SAML_IDP_ENTITY_ID` | no | `<base>/saml/metadata` | IdP entity ID |
| `SAML_IDP_PRIVATE_KEY_PEM` | yes for SAML | — | PEM (escape `\n` as literal `\n`) |
| `SAML_IDP_CERT_PEM` | yes for SAML | — | PEM |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` / `GOOGLE_HOSTED_DOMAIN` | yes for Google fallback | — | Google Workspace OIDC inbound login defaults (can be overridden by `general_settings.google_oidc_*` from Admin GUI) |
| `ZOHO_CLIENT_ID` / `ZOHO_CLIENT_SECRET` / `ZOHO_SCIM_BASE_URL` | optional | empty | **Outbound Zoho People SCIM provisioning only.** Not used for sign-in. Leave blank to disable. |
| `AWS_REGION`, `AWS_ENDPOINT_URL`, `SQS_*` | yes | — | LocalStack URLs in dev |
| `SMTP_HOST` / `SMTP_PORT` / `SMTP_USER` / `SMTP_PASS` / `SMTP_FROM` | optional fallback | — | Outbound email if Admin GUI SMTP fields are empty |
| `EMAIL_API_URL` / `EMAIL_API_KEY` | optional fallback | — | HTTP email API if Admin GUI Email API fields are empty |
| `SMS_API_URL` / `SMS_API_KEY` | optional fallback | — | SMS gateway if Admin GUI SMS fields are empty |
| `DYNAMIC_GROUP_RECONCILE_ENABLED` | optional | `true` | Set `false` to disable the 5-minute dynamic group membership sweep |
| `DYNAMIC_GROUP_RECONCILE_INTERVAL_MS` | optional | `300000` | Interval between dynamic group reconcile sweeps (minimum 60000) |
| `DEPROVISION_AFTER_MINUTES` | no | — | Fallback when **`general_settings.deprovision_after_minutes`** is unavailable (boot / pre-migration). |
| `DEPROVISION_AFTER_HOURS` | no | — | Legacy env fallback (hours → minutes). Used only if DB setting is unreadable. |
| `USE_MULTIVERSE_PIPELINE` | no | unset | GitLab CI only: set to `true` on **Run pipeline** to use shared `multiverse-pipeline` includes; leave unset for repo-local `build-prod` / `deploy-prod`. |
| `MFA_OTP_DEV_LOG` | no | — | Dev only fallback; prefer Admin GUI “Development mode” toggle |
| `SMS_DEV_LOG` | no | — | Dev only fallback; prefer Admin GUI “SMS development log” |
| `WEBAUTHN_RP_ID` / `WEBAUTHN_RP_NAME` | no | request hostname / `Lenskart IdP` | WebAuthn relying party |

---

## 11. Deployment

### 11.1 Dev (single-tier docker-compose on `pam-2`)

**Deploy model:** `pam-2` is a **deploy-only** checkout — never edit tracked files under `/opt/idp` on the server (manual patches to `scripts/*.sh` cause recurring `git pull` conflicts). Baseline configuration lives in **`.env`** (gitignored); selected runtime settings (for example portal TLS and Google OIDC GUI overrides) are persisted in MySQL `general_settings`. All code changes happen in git; the server syncs with `git reset --hard origin/main`.

**One command deploy** (sync + rebuild + restart API):

```bash
ssh pam-2
cd /opt/idp
bash scripts/deploy.sh
```

`deploy.sh` runs `sync-repo.sh` (hard reset to `origin/main`, keeps `.env`) then `restart-api.sh`.

Other commands:

```bash
# Sync repo only (fix "local changes would be overwritten by merge")
bash scripts/sync-repo.sh

# Restart API without pulling (already synced)
bash scripts/restart-api.sh

# Full stack reset (MySQL volume kept)
sudo bash scripts/fix-and-start.sh

```

**Do not** run bare `git pull` on pam-2 — use `bash scripts/sync-repo.sh` or `bash scripts/deploy.sh`.

**Do not** run raw `docker-compose up --build` — use `./dev-up.sh` or `restart-api.sh` (ContainerConfig workaround).

`./dev-up.sh` and `scripts/compose.sh` auto-remove stale `idp-api` / `lilg-api` containers before any `up --build` via `idp_rm_stale_api` (**`docker kill` + timed `docker rm -f`**, not graceful `compose stop` — long syncs can block SIGTERM). **Permanent fix:** install Compose v2 once: `sudo bash scripts/install-compose-v2.sh`.

`fix-and-start.sh` handles:
1. `.env` bootstrap from `env.dev.example` if missing.
2. Master admin block in `.env` if missing.
3. `down` + remove stale containers (works around docker-compose v1.29 `KeyError: ContainerConfig`).
4. `up -d --build`.
5. Migrations apply automatically on API startup — **no manual SQL**.
6. Wait for `/healthz`, print login info.

### 11.2 Production / multi-replica (Kubernetes)

Target topology is multi-replica API behind a load balancer with shared MySQL + Redis. Multi-replica safety (backward-compatible when new env vars are unset):

| Concern | Mechanism |
|---|---|
| Schema migrations | Default: API boot `runMigrations()` with skip-already-applied + `GET_LOCK('lilg_migrations')`; optional Helm migrate Job when `migrations.job=true` |
| Rate limiting | Redis fixed-window (`src/auth/rate-limit.ts`); fails open if Redis down |
| In-process schedulers | Redis `SET NX PX` via `withSchedLock` (`src/utils/sched-lock.ts`) — attendance-iga, access-request-expiry, connector-health; lock expires (not released early) |
| Outbox drain | Existing Redis leader election in `src/services/outbox-worker.ts` |
| SAML/OIDC signing keys | Inject `SAML_IDP_PRIVATE_KEY_PEM` + `SAML_IDP_CERT_PEM` from Vault (Agent Injector → process env on Multiverse; or External Secrets elsewhere); `ensureSamlKeys()` short-circuits; `ensureOidcKeys()` reuses SAML key when SAML is enabled |

**Lenskart Multiverse (prod EKS):** Chart values from `multiverse-application-helm`; GitLab `deploy-prod` merges **`deploy/multiverse/values-overlay.yaml`** (pod DNS) on top. Full reference values: `deploy/multiverse/values-lk-multiverse-platform-eks.yaml`.

**GitLab prod pipeline (`.gitlab-ci.yml`):** **Run pipeline** on `main` uses **local** manual `build-prod` / `deploy-prod` (Docker → ECR, Helm → EKS) unless CI variable **`USE_MULTIVERSE_PIPELINE=true`**, which loads `infra-platform/multiverse-pipeline` (requires read access to that project). MR / push-to-`main` only run `npm run build` verify jobs.

**Production SAML key generation (K8s / Vault):** do **not** rely on in-pod `ensureSamlKeys()` auto-generation (3-year validity, per-replica risk). Generate once offline with **15-year** validity and load into Vault:

```bash
bash scripts/generate-saml-idp-keys.sh
# optional: bash scripts/generate-saml-idp-keys.sh /secure/out idp.lenskart.com
```

Writes (gitignored under `.saml-idp-keys/` by default): `saml-idp.key`, `saml-idp.crt`, `saml-signing.vault.json` (`privateKeyPem` + `certPem`). For Multiverse, put PEM values into Vault path `multiverse/config/idp` as `SAML_IDP_PRIVATE_KEY_PEM` / `SAML_IDP_CERT_PEM`. Dev/EC2 3-year helper remains `scripts/gen-saml-dev-keys.sh`.

Single-instance docker-compose leaves `SKIP_MIGRATIONS_ON_BOOT` unset and always wins scheduler locks — behavior unchanged aside from rate limits now using Redis (already required).

See [Roadmap §14.A](#14-roadmap) for remaining production cutover items.

### 11.3 Docker image

Multi-stage build (`Dockerfile`):

1. `builder` — `npm ci` + `npm run build` + `npm prune --production`.
2. `runner` — Alpine + non-root user + `dumb-init` + healthcheck.
3. Copies: `dist/`, `node_modules/`, `package.json`, `web/`, `migrations/`.

### 11.4 AD connector agent (Windows, on-prem)

Install on a domain-joined Windows server that can reach AD LDAP/LDAPS and outbound HTTPS :443 to the IdP.

```powershell
cd connectors\ad-agent
copy config.example.json config.json   # edit IdP URL, connector ID, agent token, AD LDAP
npm run build
npm run package:win                    # optional — dist\lilg-ad-connector.exe

# Run at boot (recommended — no extra tools):
powershell -ExecutionPolicy Bypass -File scripts\install-scheduled-task.ps1 -InstallDir "C:\LILG\ad-connector"

# Or true Windows Service (requires NSSM from https://nssm.cc):
powershell -ExecutionPolicy Bypass -File scripts\install-service-nssm.ps1 -InstallDir "C:\LILG\ad-connector" -NssmPath "C:\Tools\nssm.exe"
```

Unregister: `scripts\uninstall.ps1`. AD credentials live only in the agent `config.json`; the IdP stores `idpUrl`, sync scope (Base DN, Sync Groups), and a hashed agent token.

---

## 12. Operations runbook

### 12.1 Common commands (on `pam-2`)

```bash
# Standard deploy after code is pushed to GitHub
bash scripts/deploy.sh

# Status
docker ps --filter name=idp-

# Restart API only (repo already synced)
bash scripts/restart-api.sh

# Logs
docker logs idp-api --tail 100 -f
docker logs idp-worker --tail 100 -f

# Compose via wrapper (never raw docker-compose on pam-2)
./dev-up.sh up -d --build lilg-api

# Diagnostics
bash scripts/diagnose.sh
bash scripts/check-user-sso.sh test.a@itinfralenskart.com

# DB shell
docker exec -it idp-mysql mysql -ulilg_app -ps3cr3t_change_me lilg

# Apply migrations manually (normally automatic on startup)
docker exec -i idp-mysql mysql -ulilg_app -ps3cr3t_change_me lilg < migrations/<file>.sql
```

### 12.2 Known issues

| Symptom | Cause | Fix |
|---|---|---|
| `git pull` — "local changes would be overwritten" | Tracked files edited on pam-2 (manual script fixes) | **`bash scripts/sync-repo.sh`** or **`bash scripts/deploy.sh`** — never commit on pam-2; use `.env` for config |
| `KeyError: 'ContainerConfig'` on `up -d --build` | docker-compose **v1.29** tries to recreate an existing container after image rebuild | **`bash scripts/deploy.sh`** or **`bash scripts/restart-api.sh`**. Permanent fix: `sudo bash scripts/install-compose-v2.sh` |
| Deploy hangs at `Removing stale API containers` / `Going to remove idp-api` | Old `compose stop` / `rm -s` waited on graceful SIGTERM; Node event loop blocked by long Google/AD sync so stop never finished | Ctrl+C, then `docker kill idp-api; docker rm -f idp-api` (or `systemctl restart docker`). Re-run **`bash scripts/deploy.sh`** (cleanup now kills first with timeouts) |
| Browser login appears to fail (no redirect) | `Secure` cookie flag rejected over HTTP | `COOKIE_SECURE=false` in `.env` |
| `Table 'lilg.lilg_sessions' doesn't exist` | Pre-migration MySQL volume | Restart API — migrations apply automatically |
| `getaddrinfo EAI_AGAIN mysql` / API crash-loop, container named `lilg-api` while DB is `idp-mysql` | API started with root `docker-compose.yml` instead of `docker-compose.dev.yml` — `lilg-api` lands on a different network and cannot resolve hostname `mysql` | `docker rm -f lilg-api` then `./dev-up.sh up -d --build lilg-api` or `bash scripts/restart-api.sh` (never use bare `docker-compose up` on pam-2) |
| `No such container: idp-api` after deploy | Same mismatch — API container is `lilg-api` from wrong compose file | Use `./dev-up.sh` / `docker-compose -f docker-compose.dev.yml`; logs: `docker logs idp-api` |
| Zoho / SP says "Signature verification failed" after deploy | IdP signing cert changed (auto-generated key was not persisted) | Re-upload current IdP metadata/certificate to SP, then ensure `saml-keys` volume is mounted at `/app/data/saml` so cert does not rotate on rebuild |

---

## 13. Security model

| Surface | Control |
|---|---|
| Local password | `bcryptjs` cost 12; default `password_policies` enforced on create/change/reset (complexity + history) |
| Session cookie | HMAC-signed (length-safe verify), `HttpOnly`, `SameSite=Lax`, `Secure` (configurable for dev). Redis cache always re-checks DB `revoked_at` + live role |
| MFA | TOTP RFC 6238, ±1 step skew, hashed backup codes. Enforced for local **and Google** login when policy/adaptive requires it. Admin MFA is opt-in via `enforce_for_admins` (same grace/defer as other users). Disable/regen requires password (local) + TOTP step-up |
| Rate limiting | 10 req / minute / (IP + email) on auth endpoints |
| Forensics | `auth_attempts` table records every attempt with reason + IP |
| Internal API | `X-Internal-Token` timing-safe compare (`INTERNAL_TOKEN`). Also required for `/diagz` and `/metrics` |
| Outbound HTTP | `assertSafeOutboundUrl` blocks loopback/private/link-local/metadata (Attendance IGA, workflow webhooks, event triggers) |
| XSS | `esc()` / `escAttrJson()` for HTML text and JSON-in-attribute sinks |
| Audit | Hash-chained `audit_log` (tamper-evident) |
| RBAC | Job hierarchy + **server-enforced** portal module R/W via `requirePortalModule` on admin/IGA routers. Coarse `ADMIN` gate still admits portal operators, but module ACL is authoritative. Google OIDC write + portal SSL mutate = **Super Admin only**. Creating `SUPER_ADMIN` accounts = Super Admin only. **PAM Credential Vault** = Super Admin only (`/api/admin/pam/*`). **Personal vault** = any authenticated user (`/api/me/vault*`, owner-scoped `user_vault_entries`; AES-256-GCM via SESSION_SECRET). |
| ABAC | `policy-engine.ts` evaluates rules on resource access |
| Headers | `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` |

---

## 14. Roadmap

The platform is being delivered in **phases**. Schema is ahead of service code so each phase only flips features on.

### Phase 1 — SSO MVP **(live)**

- ✅ SAML 2.0 IdP, IdP-initiated launch
- ✅ Local password + Google OIDC sign-in, TOTP MFA, password change, session revocation
- ✅ Pre-seeded **Zoho Mail** SAML application
- ✅ Audit log of every assertion + every login attempt
- ✅ Database migration runner

### Phase 2 — IGA Foundation **(COMPLETE)**

- ✅ Schema for applications, connectors, entitlements, roles, access requests, reviews, SoD, risk, reports, notifications (`migrations/003_iga_foundation.sql`)
- ✅ Read APIs at `/api/iga/*`; new sidebar sections
- ✅ **Approval-chain resolver** — `POST /api/iga/access-requests` (SoD pre-check, multi-level approval chain creation, SLA deadline) in `src/services/access-request-workflow.ts`
- ✅ **Access request decisions** — `POST /api/iga/access-requests/:id/decision` (approve/reject, auto-fulfil entitlements on final approval) in `src/services/access-request-workflow.ts`
- ✅ **Birthright entitlement engine** — `src/services/birthright.ts` evaluates `birthright_rule` JSON (dept / employment type / role / group / exclude) and assigns/revokes on workflow JOINER/LEAVER + admin Dry Run / Run Now; optional connector kick for outbound AD/Google provision
- ✅ **Connector dispatcher** — `src/services/connector-dispatcher.ts` routes `POST /api/iga/connectors/:id/sync` to the right sync service (AD or Google)
- ✅ **Entitlement harvest** — `src/services/entitlement-harvest.ts` + fulfill (`entitlement-fulfillment.ts`): AD/Google groups → `entitlements` catalog; grant/request pushes group membership on target
- ✅ **AD Directory Sync** — `src/services/ad-sync.ts` reconciles HRMS employees → Active Directory (provision, update, disable) when connector direction is `OUTBOUND` or `BIDIRECTIONAL`; **`INBOUND`** imports AD users into the portal only (no AD provision/disable/enable from sync, lifecycle, or outbox); inbound import **skips disabled AD accounts** (does not create new portal users); existing linked users disabled in AD are marked `SUSPENDED_AUTO` and hidden from the Universal Directory; tracks runs in `connector_runs`; connector `config_json` supports **sync scope** (`syncOrgUnits`, `syncUsers`, `includeSubOrgUnits`, `syncGroups`) — blank **Sync OUs** imports all users under **Base DN**; **New User OU** is outbound-only; multiple OUs are merged and deduplicated by objectGUID/DN; **UPN suffixes** (`upnDomain`, one per line) cover multi-domain forests — inbound uses AD `userPrincipalName` as-is; outbound provisioning picks the suffix matching `email_corp`
- ✅ **Google Workspace Sync** — `src/services/google-sync.ts` + `src/services/google-directory-config.ts`: inbound import **skips suspended Google accounts** (same rules as AD); outbound provision via Admin SDK; connector `config_json` supports **sync scope** (`syncOrgUnits`, `syncGroups`, `syncUsers`, `includeSubOrgUnits`, `provisionOrgUnit`) — blank OU/user scope syncs the full directory; non-empty filters combine with AND logic; blank/`*` **Sync Groups** auto-mirrors all Workspace groups into `groups` / `group_members` (paginated Admin SDK; requires `admin.directory.group.readonly` domain-wide delegation)
- ✅ **Connector sync scheduler** — `src/services/connector-sync-scheduler.ts` ticks every 60s (Redis `withSchedLock('connector-sync', …)`); reads each connector's `sync_schedule` (`every:15m`, `every:1h`, custom interval, or 5-field cron) and triggers `POST`-equivalent sync when due for `CONNECTED`/`ACTIVE` connectors; Directory Sync UI exposes presets + custom interval/cron
- ✅ **Password Writeback** — `src/services/password-writeback.ts` writes password changes to AD (unicodePwd/LDAP) and Google (Admin SDK); auto-links AD/Google identity by corporate email before writeback when connectors are active; AD writeback auto-retries StartTLS/LDAPS when the connector uses plain LDAP; wired into admin reset and `PUT /api/me/password`; logs to `password_writeback_log`
- ✅ **User Lifecycle** — `src/services/user-lifecycle.ts` + `src/api/admin-lifecycle.ts`: `POST /api/admin/users/:empId/suspend|unsuspend|terminate|deprovision-applications`; **`POST /api/admin/users/reconcile-directory-suspend`** for directory drift cleanup — admin suspend sets `SUSPENDED_HR` (hidden from directory, login blocked); revokes sessions (DB + Redis), enqueues DISABLE/ENABLE outbox ops to AD + Google, records `lifecycle_events`; `deprovision-applications` retries SCIM deactivate for suspended users; **`POST /api/admin/users/bulk-enable-by-email`** + Directory Sync → **Enable users** tab reactivates existing users by corporate email (no create); FSM allows `DEPROVISIONED → REACTIVATED` for admin restore; optional **`skip_suspend_if_active_elsewhere`** (General / Sync Settings) skips auto portal suspend when another AD/Google link remains ACTIVE
- ✅ **Access review campaign generator** — `POST /api/iga/access-reviews` + `POST /api/iga/access-reviews/:id/items/:itemId/decision` in `src/services/access-review.ts` (scopes: ALL_USERS, APP_SPECIFIC, HIGH_RISK; auto-closes campaign when all items reviewed; REVOKE triggers user_entitlement revocation)
- ✅ **SoD evaluator** — `src/services/sod-evaluator.ts` runs on every entitlement grant; populates `sod_violations`; full-scan available
- ✅ **Notification dispatcher** — `src/services/notification.ts` dispatches EMAIL (nodemailer), SLACK (webhook), TEAMS, IN_APP; called by access-request, lifecycle, and review workflows
- ✅ **Direct entitlement grant** — `POST /api/iga/entitlements/:entId/grant` (admin, SoD-gated)
- ✅ **Connector registration** — `POST /api/iga/connectors` now persists to DB (was 501)
- ✅ **Compliance report creation** — `POST /api/iga/reports` now creates a report record (was 501)
- ⏳ Risk engine — location / device / velocity heuristics → `login_risk_events`, `risk_scores`

**Workflow engine (live):**
- ✅ `workflow_definitions` + `event_triggers` admin CRUD at `/api/admin/workflows`
- ✅ `src/services/workflow-engine.ts` — executes step types `NOTIFY`, `GRANT_BIRTHRIGHT`, `REVOKE_BIRTHRIGHT`, `WEBHOOK` on matching `trigger_event`
- ✅ `src/services/event-dispatcher.ts` — fires event triggers + starts workflows on platform events (`JOINER`, `LEAVER`, `SUSPEND`, `ACCESS_REQUEST`, …)
- ✅ Wired into FSM transitions, user lifecycle (suspend/terminate), and access-request submission
- ✅ `workflow_runs` table + `GET /api/admin/workflows/runs` execution history
- ✅ Admin **Workflow Library** UI — step builder (no raw JSON), run history tab

### Phase 3 — Modern AM

- OIDC / OAuth OP ✅
- WebAuthn / MFA methods ✅
- **VPN / RADIUS AAA** ✅ (FreeRADIUS REST + optional UDP PAP; VPN profiles)
- WS-Fed / header SSO (planned)

- ✅ **OIDC / OAuth 2.0 Authorization Server (OP)** — discovery, JWKS, authorize (code + PKCE), token (code + refresh), UserInfo; admin client registry with edit/rotate (`src/oidc/*`, `/api/admin/oidc-clients`)
- ✅ **WebAuthn / passkeys** — registration + login (`src/auth/mfa-webauthn.ts`, `webauthn_credentials`)
- WS-Federation, header-based SSO (legacy proxy)
- Adaptive / risk-based MFA step-up (deny / MFA / allow decision)
- Account lockout policy (data already in `auth_attempts`)
- ✅ Redis-backed rate limiter for multi-instance deploys (`src/auth/rate-limit.ts`)

### Phase 4 — Productionize `idp.lenskart.com`

- TLS termination (Caddy with auto-HTTPS or Nginx + cert-manager / Let's Encrypt)
- DNS, real domain, replace `192.168.24.254:8080`
- ✅ Multi-replica API safety — migrate Job CLI + `SKIP_MIGRATIONS_ON_BOOT`, Redis rate limits, `withSchedLock` for in-process schedulers (K8s manifests / LB / Redis Sentinel still deploy-time)
- HA deploy: 2× API replicas behind LB, MySQL primary+replica, Redis Sentinel
- Secrets in AWS Secrets Manager (already wired via `@aws-sdk/client-secrets-manager`)
- MySQL backup strategy
- Move frontend to **React + Vite + TypeScript**, add as a build stage in Dockerfile

### Phase 5 — Advanced IGA

- ✅ Credential Vault (AES-GCM checkout) + PAM resource/session/system-user inventory (SUPER_ADMIN)
- ✅ **Personal Credential Vault** — end-user `/api/me/vault*` + portal **Vault** nav (`user_vault_entries`, owner-scoped)
- ✅ **App Discovery (MVP)** — portal signals + Chrome/Edge history extension (`web/extension/app-discovery`); HTTP disk cache is not readable by browsers; scan ingests `browser_app_signals`
- JIT elevation / session broker + session recording for high-risk apps
- App Discovery Phase 2 — Google Workspace audit / proxy / DNS log ingestion
- SCIM 2.0 *server* (inbound, so Workday / Zoho People can push directly into `employees`)
- Identity warehouse on Elasticsearch / OpenSearch for slice-and-dice analytics
- Compliance report templates (SOX, GDPR, HIPAA, PCI) — framework-specific control packs (generic evidence snapshots already live)
- Privilege creep / orphan account detection (dormant users + access inventory reports live under Reports)
- Scheduled report delivery (email/Slack) and SIEM streaming

### Real SAML SP onboardings (continuous)

| App | Status |
|---|---|
| **Zoho Mail** | Seeded by migration `004` — sign assertions live as soon as IdP keys are configured |
| Darwinbox HRMS | Planned |
| ServiceNow | Planned |
| Google Workspace | Planned (currently used as inbound IdP) |
| Internal apps | Planned per app |

---

## 15. Change log

> **Convention:** newest entries at the top. Each entry includes commit hash, date, summary.

### (pending) — 2026-12-05 — Portal home load: SAML SP select + async apps fetch

**Why** — All Applications could stay on a blank spinner if `/api/apps` was slow or failed (e.g. code deployed before migration `072` columns existed).

**What changed:** SAML SP registry skips `release_groups` columns until present; `repairSchemaDrift` can add them; home view paints UI immediately and loads apps in the background with timeout/error.

### (pending) — 2026-12-05 — Release identity groups in SAML and OIDC for app RBAC

**Why** — Relying parties need IdP group membership in assertions/tokens to map users to in-app roles.

**What changed:** `migrations/072_release_identity_groups_in_sso.sql`; `src/services/idp-group-release.ts`; SAML multi-valued group attribute; OIDC `groups` claim + scope; Admin UI on SAML apps and OIDC clients; integration doc updated.

### (pending) — 2026-12-05 — GitLab web pipeline without multiverse-pipeline access

**Why** — Manual **Run pipeline** failed when `lk-it/idp` cannot read `infra-platform/multiverse-pipeline`.

**What changed:** Includes gated on `USE_MULTIVERSE_PIPELINE=true`; default web path uses in-repo Docker/Helm `build-prod` / `deploy-prod` jobs.

### `065905d` — 2026-12-05 — General Settings: auto-deprovision grace (minutes)

**Why** — Operators should set deprovision delay in the admin UI, not only via env vars.

**What changed:** `migrations/071_deprovision_after_minutes.sql`; **Settings → General** field; `PUT /api/admin/general-settings`; scheduler reads `general_settings.deprovision_after_minutes` (env fallback).

### `857ec0f` — 2026-12-05 — Default auto-deprovision grace 30 minutes

**Why** — Suspended directory users should be removed from the portal catalog sooner than the previous 24h default.

**What changed:** `deprovision-scheduler` uses `INTERVAL ? MINUTE`; default **30** via `DEPROVISION_AFTER_MINUTES`; `DEPROVISION_AFTER_HOURS` still supported.

### `9ef95dc` — 2026-12-05 — Harden directory suspend reconcile and deprovision path

**Why** — Users could stay **ACTIVE** with all AD/Google links **DISABLED** (outbound AD re-linked as ACTIVE, reconcile only after inbound). **Auto-deprovision** never runs until `SUSPENDED_AUTO` + 24h.

**What changed:** Reconcile after AD/Google **outbound**; outbound AD link status from `userAccountControl`; AD inbound keeps identity link status on unchanged profiles; block portal unsuspend when all links disabled; **`POST /api/admin/users/reconcile-directory-suspend`** (optional `empId`).

### `ea82e4d` — 2026-12-05 — Single-user directory resync: reconcile portal suspend

**Why** — “Sync from directory” did not run `reconcilePortalSuspendWhenAllDirectoryLinksDisabled`, so users with both AD/Google links **DISABLED** could stay **ACTIVE** when skip-suspend-if-active-elsewhere had deferred earlier auto-suspend.

**What changed:** **`resyncEmployeeFromDirectories`** calls reconcile for that `emp_id` after per-directory probes (unless deprovisioned).

### `fcfb4ba` — 2026-12-05 — Dual-directory: suspend when all links disabled; fix outbound re-enable

**Why** — With “skip suspend if active elsewhere”, users disabled in both AD and Google could stay **ACTIVE** in the portal; outbound sync then **re-enabled** AD/Google accounts because portal state was still ACTIVE.

**What changed:**

- **`reconcilePortalSuspendWhenAllDirectoryLinksDisabled`** — after AD/Google inbound sync, suspend portal users who have no ACTIVE AD/Google links.
- **Outbound AD/Google** — do not unsuspend/re-enable directory accounts when all identity links are DISABLED; reconcile portal suspend instead.
- **AD auto-provision** — treat “Google-only” skip as **ACTIVE** Google links only (disabled Google link no longer blocks AD create).

### `5c3d0f0` — 2026-10-03 — Skip portal suspend when still active in another directory

**Why** — During dual-directory rollout, many users are suspended in one directory (e.g. Google) but still active in another (e.g. AD). Auto-suspend was locking them out of the portal.

**What changed:**

- **`migrations/070_skip_suspend_if_active_elsewhere.sql`** — `general_settings.skip_suspend_if_active_elsewhere` (default off).
- **`applyDirectorySourceDisabled`** — when the setting is on, skip `SUSPENDED_AUTO` if another AD/Google identity link is still `ACTIVE` (the disabling source’s link is still marked disabled).
- **UI** — checkbox in **Settings → General** and **Directory Sync → Sync Settings**.

### `ba91ac0` — 2026-10-02 — Directory Sync: Enable users by email

**Why** — Admins need to bulk-reactivate already-present users (suspended / departed / removed) from a list of corporate emails without creating new accounts.

**What changed:**

- **`src/fsm/states.ts`** — allow `DEPROVISIONED → REACTIVATED` for admin restore.
- **`src/services/user-lifecycle.ts`** — `enableExistingUserByEmail` / `bulkEnableUsersByEmails` (match `email_corp`, FSM to `ACTIVE`, revive local account + disabled identity links).
- **`POST /api/admin/users/bulk-enable-by-email`** — body `{ emails }` (max 5000); returns per-email results.
- **Directory Sync → Enable users** tab — paste emails or upload CSV; summary + report download.

### `c18e0bb` — 2026-10-02 — Fix admin portal crash: TypeScript syntax in api-admin.js

**Why** — After the Export all users change, Directory Sync / Admin failed to load with a module parse error. `web/js/api-admin.js` is plain browser ES modules, but `exportUsersUrl` was typed with TypeScript (`opts: { … }`), so the browser rejected the file and the SPA showed “portal could not start”.

**What changed:** **`web/js/api-admin.js`** — remove TypeScript type annotations from `exportUsersUrl`.

### `51cf893` — 2026-10-02 — Dockerfile: bump Alpine python3 pin to 3.12.15-r0

**Why** — Alpine 3.22 moved `python3` to `3.12.15-r0`; pinned `3.12.14-r0` caused `apk add` to fail in CI (`breaks: world[python3=3.12.14-r0]`).

**What changed:** **`Dockerfile`** builder stage — `python3=3.12.15-r0`.

### `b104617` — 2026-10-02 — Universal Directory: Export all users with state

**Why** — Directory Sync → Users had no way to download the full filtered directory. Admins needed a CSV of all matching users that includes lifecycle **state** (ACTIVE / SUSPENDED_AUTO / …).

**What changed:**

- **`GET /api/admin/users/export`** — uses the same filters as the Users list; CSV columns include `state` (`ilg_state`) and `sources`; BOM for Excel; up to 100k rows.
- **`web/js/views-stubs.js`** — **Export all** toolbar button downloads CSV for the current filters.
- **`web/js/api-admin.js`** — `exportUsersUrl()` builds the filtered export URL.

### `d90e104` — 2026-10-01 — QC: directory resync badges, search Local filter, state badges

**Why** — After dual-directory resync + search fixes, QC still found: (1) Sync from directory left AD/Google source badges ACTIVE when the probe said “no account”; (2) Google resync treated unknown `suspended` as active; (3) probe-complete no-ops returned HTTP 409 (red error in UI); (4) “Local only” filter included hybrid AD+local users; (5) ILG states like `SUSPENDED_AUTO` rendered as raw neutral badges.

**What changed:**

- **`directory-resync.ts`** — on per-source `NOT_FOUND`, mark that system’s identity link `DELETED`; if the suspending directory is gone and another source is still enabled, restore portal access.
- **`google-sync.ts` / `ad-sync.ts`** — unknown Google `suspended` skips lifecycle; Google connector accepts `CONFIGURED`; AD disable sets `sync_status`.
- **`admin-users.ts`** — resync no-op returns 200; Local filter matches stats; LIKE wildcard escape; safer domain classification; domain search also matches identity external ids.
- **`views-stubs.js`** — ILG state badges; false-Local sources column; pagination reclamps; “Already up to date” for resync no-ops.

### `be076b7` — 2026-09-30 — Universal Directory search: stop stale results, smarter email match

**Why** — Typing an email (e.g. `vaneet.goyal@lenskart.com`) left the search box filled while the table still showed ~32k unfiltered users. The unfiltered list request is slow; a later empty/partial response overwrote the filtered one. Closing the profile editor also called `loadUsers()` with no query. Dotted names like `vaneet.goyal` were misclassified as email-domain filters.

**What changed:**

- **`web/js/views-stubs.js`** — request-sequence guard so stale list responses are ignored; `refreshUsers()` always re-reads current filters; Enter-to-search and clear (×); empty-state hint when Available filter may hide suspended accounts.
- **`src/api/admin-users.ts`** — classify `user@domain` vs domain vs general; match local-part variants (`vaneet.goyal` → `vaneet.goyal2@…`); AND multi-word name tokens; search first/last name and identity-link external ids; domain mode only for real TLDs / multi-label hosts.

### `ebe3510` — 2026-09-30 — Per-user directory resync: honor Google suspend / AD disable

**Why** — **Sync from directory** on a Workspace-suspended user (e.g. Vaneet Goyal) reported `Google Workspace: updated` while the portal stayed `ACTIVE`. Full inbound sync already called `applyDirectorySourceDisabled`; the single-user path only flipped the identity link to `DISABLED` and never ran the lifecycle FSM.

**What changed:**

- **`resyncGoogleUserByEmpId`** — when `suspended === true`, calls `applyDirectorySourceDisabled` (and sets `sync_status = DISABLED`); when active, calls `applyDirectorySourceEnabled` (same-source guard as full sync).
- **`resyncAdUserByEmpId`** — same for AD `userAccountControl` ACCOUNTDISABLE; result includes `disabled`.
- **`directory-resync.ts`** — messages distinguish suspended/disabled vs updated; response adds `directoryDisabled` for the profile banner.
- **User profile drawer** — warning banner when the directory reports the account disabled (instead of a green “Synced”).

### (pending) — 2026-09-30 — Manual directory sync: AD + Google full sync, async runs, per-user re-sync

**Why** — Three gaps in getting a directory change into the portal. AD had no full sync at all (`runAdSync` hard-coded `run_type = 'INCREMENTAL'` and no UI exposed it). Google full sync ran inside the HTTP request, so a large tenant resync outlived the proxy timeout and the console reported a failure while the sync was still running. And a single user whose AD attributes changed could not be refreshed without a whole-directory run.

**What changed:**

- **`runAdSync(connectorId, { runType })`** + `triggerConnectorSync(…, { runType })` — AD and Google both accept `FULL_SYNC`; `POST /api/iga/connectors/:id/sync` takes `{ runType }` and returns the `runId`.
- **`GET /api/iga/connectors/:id/runs/:runId`** — single-run status for polling; `waitForLatestRunId()` in `connector-run-lifecycle.ts` resolves the id for a fire-and-forget run.
- **`POST /api/admin/directory/google/{full-sync,sync-now}`** — now start the sync and return immediately (`status: STARTED` + `runId`); a stale run is force-reclaimed first so a previous timeout cannot block the admin. Audit entries are written when the run finishes.
- **`POST /api/admin/users/:empId/resync-directory`** + **`src/services/directory-resync.ts`** — probes **both** directories and writes whatever each reports: `resyncAdUserByEmpId()` matches sAMAccountName link → objectGUID/employeeID → email, `resyncGoogleUserByEmpId()` matches stored Google id → primary email (never email first, since that is what goes stale). Each probe returns `UPDATED | NOT_FOUND | NO_CONNECTOR | CONFLICT | ERROR`. Suspended Google / disabled AD accounts also run the same lifecycle as full inbound sync (`applyDirectorySourceDisabled` / `Enabled`), then **`reconcilePortalSuspendWhenAllDirectoryLinksDisabled(empId)`** when every AD/Google link is disabled.
- **Absent-everywhere removal** — when every *configured* directory answers `NOT_FOUND`, the employee is deprovisioned (`deprovisionUser`, sessions + app access revoked, AD/Google links marked `DELETED`), which hides them from the Universal Directory. Never triggered by a missing connector, a bind error, or an email clash, and never for accounts with an active `local_accounts` row or with no directory link at all.
- **Directory Sources** — per-row **Full sync** button; **Google sync settings** and the button both poll the run and report processed / OK / failed counts.
- **User profile drawer** — **Sync from directory** button (confirms before removal, lists the per-source outcome; warns when the source account is disabled/suspended).

### (pending) — 2026-09-30 — AD sync: follow an email change instead of stranding a duplicate row

**Why** — Changing `mail` in Active Directory left the old address visible in the directory. Every match and repair path keyed off email, so once the address changed the `AD-<hash>` row built from the previous one became unreachable: the AD link moved to the row owning the new mailbox and the placeholder stayed behind as a second ACTIVE row with the stale email.

**What changed:**

- **`src/services/ad-sync.ts`** — `resolveEmpIdForAdUser()` absorbs the `AD-<hash>` placeholder for an account whose mailbox now matches a canonical row, locating it by sAMAccountName link **or** `ad_object_guid` (the link may already have moved). `objectGUID` is also a match fallback, so an account renamed to a brand-new address updates its existing row rather than creating another one. Only `AD-<hash>` placeholders are absorbed — HR and Google rows are never deleted.
- **`AdInboundSyncCache`** — new `empByAdGuid` index, built from the employee rows already loaded (no extra queries per user).

### (pending) — 2026-09-30 — Portal launch URL: honor admin input, support GitLab

**Why** — Saving a Portal launch URL silently did nothing: an explicit value was kept only when it matched a Grafana-style pattern, so GitLab's `/users/auth/openid_connect` was discarded and the field reloaded empty. A GitLab client that registers only the `/callback` redirect also had no inferable launch URL.

**What changed:**

- **`src/oidc/portal-launch.ts`** — an admin-entered URL is stored verbatim and tagged `portalLaunchUrlSource: 'EXPLICIT'`; heuristics only apply to inferred values. New `inferOmniauthStyleLaunchUrl()` derives `/users/auth/<provider>` from its `/callback` redirect (GitLab).
- **`src/oidc/portal-launch.test.ts`** — GitLab omniauth derivation and entrypoint detection.

### (pending) — 2026-09-30 — Search on Groups, SAML apps, and OIDC apps lists

**Why** — Long lists (21k-member directory groups, every registered SP / client) had no way to find one row.

**What changed:**

- **Identity → Groups → Directory Groups** — client-side search over name, type, source, and rule, with a shown/total count.
- **Applications → SAML** — search over name, slug, entity ID, and ACS URL.
- **Applications → OIDC / OAuth** — search over name, client ID, and redirect URIs; filter survives list reloads.

### (pending) — 2026-09-30 — Request Access: roles and entitlements do not require JIT

**Why** — With no JIT application the catalog showed “Nothing new to request” and told admins to enable a workflow. Role and entitlement requests do not use that workflow. Entitlements with `requestable = 1` were also hidden when they had a directory connector id.

**What changed:**

- **`GET /api/iga/entitlements?requestable=1`** — honors the requestable flag only.
- **`web/js/views-end-user.js`** — catalog copy no longer treats missing JIT as “nothing to request”; load errors are shown; entitlement page size is 200.

### (pending) — 2026-09-30 — Governance report: admin approve / reject access requests

**Why** — Reports → Access requests listed pending requests with no action. Admins had to find Identity Governance → Access Requests.

**What changed:**

- **`web/js/views-admin.js`** — Pending rows get Approve / Reject. Uses existing admin-override decision (`POST /api/iga/access-requests/:id/decision` with `adminOverride`): remaining approvers are marked decided, reject requires a reason, approve fulfills the grant immediately. Justification is shown on the row.

### (pending) — 2026-09-29 — Dashboard KPIs: pending tasks + local admins counts

**Why** — Overview tiles overstated work: Pending tasks counted every `access_request_approvals` row with `PENDING` (multi-level + stale), and Local admins counted all active `local_accounts` (including password-only USER rows), not console roles.

**What changed:**

- **`GET /api/admin/dashboard`** — `pendingApprovals` = live `access_requests` with `status = 'PENDING'`; `pendingReviews` = PENDING items on ACTIVE campaigns; `localAdmins` matches Admin Central (admin/`portal_role_id` filter).

### (pending) — 2026-09-25 — OIDC: refresh portal tile launch when redirect URIs change

**Why** — Editing OIDC redirect URIs (e.g. PMM-EKS from `pmm-eks.lenskart.com` → `pmm.lenskart.internal`) left the user portal tile on the old host: stored `portalLaunchUrl` in `app_protocol_configs` always won over newly inferred redirects.

**What changed:**

- **`src/oidc/portal-launch.ts`** — discard stored *inferred* launch when its origin no longer matches current redirect URIs; `refreshFromRedirects` on redirect-only saves re-derives the tile URL.
- **`src/api/config-oidc-clients.ts`** — pass `refreshFromRedirects` on PUT when redirects change without an explicit `portal_launch_url`; GET returns `portal_launch_url`.
- **`web/js/views-stubs.js`** — Edit application modal: Portal launch URL field (blank = re-derive from redirects).
- **`src/oidc/portal-launch.test.ts`** — stale-host vs matching-host cases.

### (pending) — 2026-09-28 — OIDC apps: outbound SCIM provision / deprovision

**Why** — SAML apps could enable SCIM lifecycle; OIDC clients could only SSO, so SaaS accounts were not auto-disabled on access revoke.

**What changed:**

- **`PUT/DELETE /api/admin/oidc-clients/:id/scim-config`** — same outbound SCIM config as SAML (base URL, bearer, DEACTIVATE/DELETE).
- **`src/services/app-protocol-config.ts`** — configure/disable SCIM by catalog `app_id` (OIDC-mirrored applications).
- **Admin → OIDC / OAuth** edit modal — Enable SCIM provisioning; list shows Lifecycle badge.
- **`docs/Application_Integration_Requirements.md`** — OIDC + SCIM documented.

### (pending) — 2026-09-27 — Directory users search: harden identity_sources render

**Why** — Universal Directory → Users could show “1 Matching current filters” with an empty red error bar: `identity_sources` from `GROUP_CONCAT` sometimes arrived as a non-string and the table renderer threw.

**What changed:**

- **`src/api/admin-users.ts`** — `CAST(... AS CHAR)` on `GROUP_CONCAT`; coerce `identity_sources` to a string before JSON.
- **`web/js/views-stubs.js`** — `parseIdentitySources()` + per-row try/catch so one bad row cannot blank the list.

### (pending) — 2026-09-27 — Google SSO employee match + AD no-such-account mislabel

**Why** — Login Attempts showed `no-such-account` for users who believed they used Google. That reason is only written by the **AD password** path (Gmail password on the AD form fails). Separately, Google SSO only matched exact `email_corp`, so `@lenskart.in` vs `@lenskart.com` looked like “account does not exist”, and Google outcomes were not audited.

**What changed:**

- **`src/auth/google-employee-lookup.ts`** — resolve via email_corp / personal / local_accounts / Google identity link / unique local-part across hosted domains.
- **`src/auth/middleware.ts`** + **`auth-attempts.ts`** — log `google-ok:*` / `google-no-employee` / etc. to Login Attempts.
- **`src/services/ad-auth.ts`** / **`local-auth.ts`** / **`radius-auth.ts`** — AD LDAP outages → `ad-unavailable` (503), not `no-such-account`.
- **`web/js/views-end-user.js`** — password step labeled AD password; clarify Gmail uses the Google button.

### (pending) — 2026-09-25 — Google incremental group refresh + MFA grace harden

**Why** — Scheduled Google sync always runs `INCREMENTAL` and previously **skipped** auto-all group membership refresh, so Identity → Groups stayed stale unless someone clicked Full Sync. Separately, Google portal sign-in could fail with `auth_failed` if `employees.mfa_grace_started_at` was missing (migration 069) because `ensureMfaGraceStarted` threw into the OAuth callback.

**What changed:**

- **`src/services/group-sync.ts`** / **`google-sync.ts`** — incremental + auto-all now syncs a progressive batch (~50 oldest/new groups per run) instead of skipping; Full Sync still refreshes all.
- **`src/auth/mfa-grace.ts`** / **`middleware.ts`** — grace start never throws into Google login.
- **`src/db/schema-repair.ts`** — adds `mfa_grace_started_at` if migration lagged.
- **`web/js/views-stubs.js`** — Sync Groups help text matches progressive incremental behavior.

### (pending) — 2026-09-25 — Fix directory users crash on identity_sources

**Why** — Universal Directory → Users failed with `(u.identity_sources || "").split is not a function` because BLOB `typeCast` treated MySQL `GROUP_CONCAT` (text BLOB) as a binary Buffer.

**What changed:**

- **`src/db/connection.ts`** — `typeCast` only forces Buffer for binary BLOBs (`charsetNr === 63`).
- **`web/js/views-stubs.js`** — tolerate string, array, or Buffer-JSON for `identity_sources`.

### (pending) — 2026-09-25 — Mount public app icon route

**Why** — App icon upload stored `icon_data` and set `icon_url` to `/api/public/apps/:appId/icon`, but the preview always failed because `publicAppIconsRouter` was never mounted in `src/index.ts`.

**What changed:**

- **`src/index.ts`** — `app.use('/api/public/apps', publicAppIconsRouter)` (unauthenticated GET `/:appId/icon`).

### (pending) — 2026-09-25 — Fix app icon / branding logo corruption on serve

**Why** — Uploaded app icons showed “Uploaded” but the preview was a broken image: MySQL BLOB bytes were sometimes not returned as `Buffer`, and saving the form with an absolute/`?v=` icon URL caused `reconcileApplicationIconUrl` to **wipe `icon_data`**.

**What changed:**

- **`src/services/app-icons.ts`** — `coerceDbBinary`; normalize upload paths (host/`?v=`); reconcile keeps bytes for our upload URLs.
- **`src/api/app-icons.ts`** / **`config-branding.ts`** — serve coerced buffers; sniff MIME; `res.end(buf)`.
- **`src/db/connection.ts`** — `typeCast` returns Buffer for **binary** BLOB columns only.
- **`web/js/app-icon-ui.js`** — store canonical path after upload; preview `onerror` hint.

### (pending) — 2026-09-25 — Enforce MFA grace end (no endless skip)

**Why** — After the MFA setup grace period ended, users could still click skip / “Set up on next sign-in” and get a portal session. Redis grace keys used a TTL equal to the grace window, so once the key expired the next login started a **new** grace window (`SET NX`).

**What changed:**

- Migration **`069_mfa_grace_started_at.sql`** — `employees.mfa_grace_started_at` (durable grace start).
- **`src/auth/mfa-grace.ts`** — persist start in MySQL; heal legacy Redis + prior defer/enroll-pending `auth_attempts`; do not reset after expiry.
- **`POST /auth/local/login/mfa-enroll/defer`** — returns `403 MFA_GRACE_EXPIRED` when grace remaining ≤ 0 (no session).
- **`web/js/views-end-user.js`** — hide skip button when grace is inactive; show “cannot skip” message.

### `96e41a1` — 2026-09-24 — Login AD/Gmail polish + pam-2 deploy hang fix

**Why** — Login copy needed clearer **Lenskart AD Email** labeling and Google button text; pam-2 `deploy.sh` could hang forever removing `idp-api` during long syncs.

**What changed:**

- **`web/js/views-end-user.js`** — label **Lenskart AD Email**; Google button **Login with Lenskart Gmail account** (bold brand words); compact form layout.
- **`web/css/styles.css`** / **`web/index.html`** — tighter login card alignment + cache bust.
- **`scripts/compose-lib.sh`** — `idp_rm_stale_api` uses timed `docker kill` + `docker rm -f` first (no graceful `compose stop`).
- **`src/index.ts`** — shutdown closes RADIUS UDP and `closeAllConnections()`.
- **§11 / §12.2** — document kill-first cleanup and hang recovery.

### (pending) — 2026-09-19 — Application Access Policy: allow all users

**Why** — Operators need to open selected SAML/OIDC apps to every active employee without creating USER or GROUP assignments for each person.

**What changed:**

- Migration **`068_app_allow_all_users.sql`** — `applications.allow_all_users` + audit action `ALLOW_ALL`.
- **`evaluateAppLaunch` / `hasPolicyAppAccess`** — when enabled, any ILG-active user may launch; IP allowlist still enforced at SSO.
- **`PUT /api/admin/app-access-policy/applications/:id/allow-all-users`** — admin toggle.
- **Application Access Policy → Assign Access** — Assignment Type **All users** in the grant modal; Active Assignments lists `ALL_USERS` rows with Restrict.

### (pending) — 2026-09-19 — Harden app icon upload when icon_data columns missing

**Why** — Icon upload returned generic **Internal server error** when migration 067 had not created `applications.icon_data` / `icon_mime`.

**What changed:**

- Migration **`067_app_icon_upload.sql`** — information_schema-based ALTER (idempotent heal).
- **`src/db/schema-repair.ts`** + **`ensureAppIconColumns()`** — create missing columns on boot / first upload.
- Clearer API errors for SAML/OIDC icon upload; UI clears stuck “Uploading…” state.

### 397d407 — 2026-09-18 — SAML / OIDC application icon upload

**Why** — Admins could only paste an external Icon URL for portal tiles. Air-gapped and brand-controlled deployments need an upload path like branding logos.

**What changed:**

- Migration **`067_app_icon_upload.sql`** — `applications.icon_data` / `icon_mime` (DB-backed for multi-replica).
- **`src/services/app-icons.ts`** — shared upload/serve helpers; syncs `icon_url` to matching SAML SP by slug.
- **`POST/DELETE /api/admin/saml-apps/:id/icon`**, **`POST/DELETE /api/admin/oidc-clients/:id/icon`**, **`POST/DELETE /api/iga/applications/:id/icon`**, **`GET /api/public/apps/:appId/icon`**.
- Admin UI — upload / preview / remove on SAML register+edit, OIDC wizard+edit, and catalog app forms (`web/js/app-icon-ui.js`).
- `iconUrl` validation accepts site-relative paths (uploaded icons) as well as http(s) URLs.

### 7e6861b — 2026-09-17 — Stop AD multi-account suspend/unsuspend flip-flop + clearer reasons

**Why** — Users like `vivocity@lenskart.sg` (LKST1061) stayed `SUSPENDED_AUTO` while Identity Links showed Google+AD **ACTIVE**, and Audit flipped every few minutes (`DIRECTORY_ENABLED:AD` → `DIRECTORY_DISABLED:AD`). A second AD account sharing the same email/employeeID was driving disable/enable independently of the linked `sAMAccountName`.

**What changed:**

- **`src/services/ad-sync.ts`** — collect one lifecycle intent per employee after inbound; only the **linked / emp_id-matching** AD account may set enable/disable (ignore secondary accounts).
- **`src/services/user-lifecycle.ts`** — store human-readable `evidence.detail` (which SAM/DN); enable match uses reason prefix.
- **`src/api/admin-audit.ts`** — User activation Reason column prefers `evidence.detail`.
- **`src/services/google-sync.ts`** — richer Google suspend/enable detail text.

### 33a13e2 — 2026-09-16 — Prevent AD outbound from creating duplicate users when email already exists

**Why** — Outbound AD provision searched only the connector Base DN / Sync OUs (e.g. `OU=IT`). Existing accounts in other OUs (e.g. `OU=Offline` with the same `mail`) were missed, so sync created a second user in IT with a generated sAMAccountName (e.g. `kapilavai.shankar`) while reusing the same email.

**What changed:**

- **`src/adapters/ad-adapter.ts`** — email/UPN lookup for reconcile + create runs against the **domain root**; refuse `createUser` when mail/UPN already exists; pick best match when duplicates already exist.
- **`connectors/ad-agent/src/ad-ldap.ts`** — same domain-wide find-by-email + create guard for on-prem agent provisioning.

### 8e4ed24 — 2026-09-16 — Stop AD sync mass re-activation and duplicate Slack DEPROVISION logs

**Why** — AD inbound sync treated every enabled AD account as a reason to unsuspend `SUSPENDED_AUTO` (`DIRECTORY_ENABLED:AD`), waking users suspended by Google/Attendance/IGA. Each real suspend also called SCIM twice (`DIRECTORY_DISABLE` + `FSM:SUSPENDED_AUTO`), flooding App provisioning with SKIPPED “user not found in Slack” rows.

**What changed:**

- **`src/services/user-lifecycle.ts`** — `applyDirectorySourceEnabled` only unsuspends when the latest auto-suspend reason is `DIRECTORY_DISABLED:<same source>`; `preserveIlgStateOnDirectoryImport` keeps `SUSPENDED_AUTO`; directory disable no longer double-calls app revoke (FSM already does).
- **`src/services/ad-sync.ts`** — use enable result for `ilg_state`; skip unchanged rows when enable was a no-op.
- **`src/services/app-scim-provision.ts`** — do not write SKIPPED provision-log rows for automated lifecycle when SCIM user is already absent.

### 3e536e4 — 2026-09-15 — Stop Google sync re-suspending already disabled users

**Why** — Audit → User activation showed ~190k `ACTIVE → SUSPENDED_AUTO` / `DIRECTORY_DISABLED:GOOGLE` rows on each Google sync for store accounts that were already deactivated. Inbound treated a missing `suspended` flag as “active”, reactivated `SUSPENDED_AUTO` users, then re-suspended them when Google reported `suspended: true`.

**What changed:**

- **`src/services/google-sync.ts`** — only flip ILG state when Google sends an explicit `suspended` boolean; skip FSM disable when already non-accessible; count `disabled` only on real transitions.
- **`src/services/user-lifecycle.ts`** — `applyDirectorySourceDisabled` / `Enabled` return whether a transition was applied.

### b7e2e16 — 2026-09-12 — Persist SCIM disable on SAML app edit

**Why** — Unchecking **Enable SCIM provisioning** and saving left SCIM on: the UI returned `null` and skipped the API call, so the checkbox reappeared checked on reopen.

**What changed:**

- **`DELETE /api/admin/saml-apps/:id/scim-config`** — disables outbound SCIM (`applications.provisioning = 0`, SCIM protocol `active = 0`; sealed token kept for re-enable).
- **`src/services/app-protocol-config.ts`** — `disableAppScimProvisioning`.
- **`web/js/views-admin.js`** / **`api-admin.js`** — uncheck + save calls DELETE; list exposes `scim_base_url` / `scim_token_stored` for re-enable without re-entering the token.
- **`PUT .../scim-config`** — reuses inactive sealed token (open then re-seal) when bearer token left blank.

### (pending) — 2026-09-20 — Google incremental sync: skip auto-all group membership refresh

**Why** — With Sync Groups blank/`*` (auto-all), every incremental run re-synced ~1445 Workspace groups after 11k users, so hourly schedules never reached SUCCESS and older runs looked “FAILED” from reclaim.

**What changed:** **`src/services/google-sync.ts`** — on `INCREMENTAL` + auto-all groups, skip group membership sync (users/attrs still update); full group refresh only on **Full Sync** or when Sync Groups is an explicit list.

**Superseded 2026-09-25** — progressive batch refresh on incremental (see entry above) instead of a full skip.

### (pending) — 2026-09-19 — Google sync: stop false stale-timeout failures + fix department updates

**Why** — Google Workspace sync of ~11k users was marked **FAILED / Reclaimed: stale timeout** every 3 hours even with 0 user failures (inbound finished, then group sync had no heartbeats). Departments often stayed blank because OU/custom-schema fallbacks were weak and `sync_department` TINYINT flags were not coerced safely.

**What changed:**

- **`src/services/connector-run-lifecycle.ts`** — stale reclaim requires a missing/old `progressAtMs` heartbeat; age ceiling raised to 12h.
- **`src/services/group-sync.ts`** + **`google-sync.ts`** — group-phase progress heartbeats so long membership syncs are not reclaimed.
- **`src/services/google-attr-map.ts`** — stronger department extraction (primary org, custom schemas, OU); `isGoogleSyncFlagOn()` for sync_* flags.
- **`migrations/067_employees_dept_role_widen.sql`** — widen `employees.dept_id` / `role` to VARCHAR(255).

### (pending) — 2026-09-12 — Fix user-activation UNION collation mismatch

**Why** — Audit → User activation failed with `Illegal mix of collations for operation 'UNION'` because `lifecycle_events`, `state_transitions`, `audit_log`, and `employees` use mixed utf8mb4 collations in prod.

**What changed:** **`src/api/admin-audit.ts`** — coerce all UNION string columns with `CONVERT(... USING utf8mb4) COLLATE utf8mb4_unicode_ci`.

### (pending) — 2026-09-12 — Create missing state_transitions table for activation audit

**Why** — Prod DB `idp` had no `state_transitions` table (only defined in `schema.sql`, never shipped as a migration), so Audit → User activation & deactivation failed with `Table 'idp.state_transitions' doesn't exist`.

**What changed:**

- **`migrations/066_state_transitions.sql`** — create FSM transition history table.
- **`src/api/admin-audit.ts`** — runtime `CREATE TABLE IF NOT EXISTS` heal; fall back to `lifecycle_events` + `audit_log` if FSM table still unavailable.

### d621432 — 2026-09-12 — Fix User activation audit tab Internal server error

**Why** — `GET /api/admin/audit/user-activation` returned HTTP 500 on prod; the UNION query mixed ENUM/TEXT types and used fragile CASE…NULL filters unlike the known-good lifecycle report.

**What changed:** **`src/api/admin-audit.ts`** — align filters with lifecycle report SQL, CAST ENUM/TEXT columns for UNION safety, compute activation kind in JS, return SQL error message to the UI.

### 430e693 — 2026-09-12 — Audit: user activation log tab + fix empty app provisioning log

**Why** — Operators needed a dedicated Audit tab for portal activate/deactivate evidence, and App provisioning log often appeared empty when migration `064` was missing or historical SAML assertions were never copied into `app_provision_log`.

**What changed:**

- **`migrations/065_app_provision_log_heal.sql`** — ensure `app_provision_log` exists; backfill rows from `saml_assertion_log`.
- **`src/services/app-provision-log.ts`** — `ensureAppProvisionLogTable()` heal on write when table is missing.
- **`src/api/admin-audit.ts`** — surface provisioning query errors (no silent empty); `GET /api/admin/audit/user-activation` for suspend/unsuspend/terminate/rehire.
- **`web/js/views-admin.js`** — Audit tabs: **App provisioning log** + **User activation & deactivation**; report catalog links.

### 899d411 — 2026-09-09 — AD INBOUND: sync users into portal without disabling AD accounts

**Why** — Production AD connector is inbound-only for now: portal should import users from AD but must not disable, enable, provision, or delete AD accounts when admins suspend users or sync runs outbound reconciliation.

**What changed:**

- **`src/services/connector-adapters.ts`** — `loadActiveAdConnector()`, `isAdInboundOnlyConnector()`, `shouldSkipAdOutboundOp()`; portal suspend/unsuspend skips immediate AD disable/enable when direction is `INBOUND`.
- **`src/services/outbox-worker.ts`** — skips AD/LDAP `DISABLE`, `ENABLE`, `DELETE`, `CREATE_USER` for inbound-only connectors (does not update `identity_links` on skip).
- **`src/services/user-lifecycle.ts`** — does not enqueue AD outbound lifecycle ops when connector is `INBOUND`. Password writeback unchanged.

### (pending) — 2026-09-09 — AD test: explain signing/Kerberos policy vs simple bind

**Why** — On-prem PowerShell succeeds with SASL/Negotiate + signing on :389, but EKS IdP uses LDAP simple bind; operators need Test Connection to explain AD Agent vs LDAPS instead of generic errors.

**What changed:**

- **`src/services/connector-health.ts`** — `formatAdLdapTestError()` returns `AD_AUTH_POLICY` / `AD_PLAIN_BIND_REJECTED` with guidance for LDAPS :636, StartTLS, or on-prem AD Agent.

### (pending) — 2026-09-09 — Plain LDAP: enforce ldap://:389 only (no TLS, no :636 probe)

**Why** — Packet capture on plain-LDAP connectors still showed TLS ClientHello (`16 03 01`) on :389; duplicate adapter builders also defaulted `useSsl` from `AD_URL` env when connector flags were missing.

**What changed:**

- **`src/services/ad-ldap-connect.ts`** — `resolveAdLdapConnectionParams()`, `isPlainLdapConnector()`, `parseAndNormalizeAdConnectorConfig()`; plain LDAP forces `ldap://host:389` with no StartTLS/LDAPS fallback on test, sync, login, or outbox paths.
- **`src/adapters/ad-adapter.ts`** — omit `tlsOptions` on `ldap://` (ldapts treats any tlsOptions as immediate TLS).
- **`connector-adapters.ts`**, **`ad-auth.ts`**, **`password-writeback.ts`**, **`entitlement-*.ts`**, **`ad-sync.ts`** — use shared LDAP connect helpers (no per-file TLS defaults).

### (pending) — 2026-09-09 — Plain LDAP: stop ldapts from sending TLS ClientHello on port 389

**Why** — Packet capture on plain LDAP showed first payload `16 03 01` (TLS ClientHello) on :389; DC reset the session. `ldapts` treats any `tlsOptions` on the Client as immediate TLS, even for `ldap://` URLs.

**What changed:**

- **`src/adapters/ad-adapter.ts`** — pass `tlsOptions` only for `ldaps://`; StartTLS still passes opts to `startTLS()`, plain LDAP omits them on connect.
- **`connectors/ad-agent/src/ad-ldap.ts`** — same fix for on-prem agent.
- **`src/services/connector-health.ts`** — normalize AD connector config before connectivity test.

### (pending) — 2026-09-09 — AD connector test/sync use saved protocol only (no TLS fallback)

**Why** — Packet capture showed TLS ClientHello on port 389 while the UI was set to plain LDAP; Test Connection auto-retried StartTLS and LDAPS, confusing network triage and violating the saved connector protocol.

**What changed:**

- **`src/services/ad-ldap-connect.ts`** — `connectAdAdapter()` uses the saved protocol only; `connectAdAdapterWithFallback()` (StartTLS/LDAPS escalation) remains for password writeback only.
- **`src/services/connector-health.ts`**, **`ad-sync.ts`**, **`group-sync.ts`** — test and sync call `connectAdAdapter()`; errors reference the configured URL/port only.

### (pending) — 2026-09-08 — Clearer AD ECONNRESET hint for cloud IdP → on-prem AD

**Why** — Test Connection on EKS prod showed raw `read ECONNRESET` with no guidance; direct LDAP from cloud to on-prem AD usually requires AD Agent or firewall rules.

**What changed:**

- **`src/services/connector-health.ts`** — friendly message for `ECONNRESET` / `ECONNABORTED` / `EPIPE` suggesting on-prem AD Agent or firewall LDAP/LDAPS to DC.

### (pending) — 2026-09-08 — Dynamic group auto-reconcile every 5 minutes

**Why** — Email-domain / department dynamic groups (e.g. FOS Users) only picked up new members on manual Reconcile or full directory sync; admins need automatic membership refresh.

**What changed:**

- **`src/services/dynamic-group-scheduler.ts`** — every 5 min (Redis `withSchedLock`), runs `reconcileAllDynamicGroups()` on the API process.
- **`src/index.ts`** — starts scheduler at boot.
- **`web/js/views-stubs.js`** — dynamic group members modal notes 5-minute auto-refresh.
- **Env:** `DYNAMIC_GROUP_RECONCILE_ENABLED` (default on), `DYNAMIC_GROUP_RECONCILE_INTERVAL_MS` (default 300000).

### (pending) — 2026-09-08 — Group members search and CSV export

**Why** — Dynamic and synced group member modals had no way to search the list or export members (e.g. FOS Users group).

**What changed:**

- **`web/js/views-stubs.js`** — Group **Members** modal: filter by name/email/ID; **Export CSV** (respects current filter); member count label.

### (pending) — 2026-09-08 — Fix dynamic group create 500 on legacy schema / large domains

**Why** — Creating DYNAMIC groups (especially by email domain like `@lenskart.in`) returned **Internal server error** on some deployments: reconcile queried `groups.source_system` before migration 014, and inserted members one row at a time (timeout on large domains).

**What changed:**

- **`src/services/dynamic-groups.ts`** — schema-aware group load (legacy DB without `source_system`); batch member insert/delete (300 per chunk).
- **`src/api/config-groups.ts`** — duplicate name → 409; reconcile failure after create → 201 with `reconcile.error` instead of 500.
- **`web/js/views-stubs.js`** — show reconcile warning when group is created but membership sync failed.

### (pending) — 2026-09-08 — Directory search, domain dynamic groups, optional SCIM on SAML save

**Why** — Universal Directory domain searches (e.g. `fos.lenskart.in`) sometimes returned unrelated users; admins need email-domain dynamic groups (e.g. all `@fos.lenskart.in` users); SAML app save failed when SCIM fields were empty because Slack pre-filled a SCIM base URL.

**What changed:**

- **`src/api/admin-users.ts`** — domain-style `q` matches `email_corp` suffix (`%@domain`) instead of substring-only LIKE.
- **`web/js/views-stubs.js`** — reliable initial user-directory load; DYNAMIC groups support **email domains** (with optional departments); `GET /email-domains` picker.
- **`src/services/dynamic-groups.ts`** — `rule_json.email_domains`; reconcile on email or department change.
- **`src/api/config-groups.ts`** — `email_domains` on create/update; `GET /email-domains`.
- **`web/js/views-admin.js`** — **Enable SCIM provisioning** checkbox on SAML edit; no SCIM validation/save when disabled; removed Slack default SCIM URL prefill.

### (pending) — 2026-09-04 — Pod DNS config for Multiverse EKS (lenskart.in resolver)

**Why** — IDP pods on `lk-multiverse-platform-eks` must resolve on-prem / corp hostnames via the internal nameserver `192.168.32.3`.

**What changed:**

- **`deploy/multiverse/values-lk-multiverse-platform-eks.yaml`** — `dnsPolicy: None`, `dnsConfig` with nameserver `192.168.32.3`, search domain `lenskart.in`, `ndots: 2`.
- **`charts/lilg/`** — optional `dnsPolicy` / `dnsConfig` values wired into API, worker, and migrate Job pod specs.

### (pending) — 2026-09-04 — OIDC authorize redirect URI + access policy fixes (Grafana / PMM)

**Why** — Grafana/PMM SSO failed with “Login provider denied login request” when the registered redirect URI was `…/graph/login` but the SP sends `…/graph/login/generic_oauth`, and when Access Policy grants were stored on `applications.id` but authorize checked the wrong id.

**What changed:**

- **`src/oidc/redirect-uris.ts`** — normalize and match Grafana-style redirect URIs; auto-expand `…/login` → `…/login/generic_oauth` on client create/update and catalog sync.
- **`src/oidc/clients.ts`**, **`src/oidc/router.ts`** — flexible redirect URI validation; canonical URI on auth codes; fuzzy match at token exchange.
- **`src/oidc/portal-apps.ts`** — `OidcPortalApp.appId` (`applications.id`); `getOidcLinkedApplication()` for authorize checks; repair redirect URIs on sync.
- **`src/services/app-access-policy.ts`** — `hasPolicyAppAccessByAppId()`; `evaluateAppLaunch` accepts `appId` for OIDC grant resolution.
- **`src/api/apps.ts`** — OIDC tile `id` is catalog `applications.id`.

### (pending) — 2026-09-04 — OIDC portal launch URL inference (Grafana / PMM subpaths)

**Why** — Portal tile launch for Grafana-based apps (including PMM under `/graph`) failed with “Login provider denied login request” because the IdP redirected to a bare login or callback URL instead of the SP’s `…/login/generic_oauth` entrypoint.

**What changed:**

- **`src/oidc/portal-launch.ts`** — infer `/graph/login/generic_oauth` (and root `/login/generic_oauth`) from redirect URIs; never treat arbitrary redirect URIs as launch URLs; repair invalid stored `portalLaunchUrl` on sync.
- **`src/api/config-oidc-clients.ts`** — `portal_launch_url` on PUT; re-sync launch config after redirect URI updates.
- **`web/js/views-stubs.js`** — optional **Portal launch URL** on OIDC registration wizard (auto-filled for Grafana/PMM).
- **`src/oidc/portal-launch.test.ts`** — unit tests for launch URL inference.

### (pending) — 2026-09-04 — Remove 200 cap on directory group auto-sync

**Why** — Auto-discovered Google Workspace and AD security groups stopped at 200; large tenants need every group mirrored when Sync Groups is blank or `*`.

**What changed:**

- **`src/services/group-sync.ts`** — paginate through all Google groups (no `GOOGLE_GROUP_AUTO_CAP`).
- **`src/adapters/ad-adapter.ts`** — `listDirectoryGroups()` returns all security groups from LDAP search.
- **`connectors/ad-agent/src/ad-ldap.ts`** — same for on-prem AD agent group harvest.
- **`web/js/views-stubs.js`** — connector scope hints no longer mention max 200.

### (pending) — 2026-09-04 — OIDC apps in end-user portal catalog

**Why** — Registered OIDC/OAuth clients with Application Access Policy grants did not appear under **All Applications**; `/api/apps` only listed SAML service providers.

**What changed:**

- **`src/oidc/portal-apps.ts`** — mirror active `oidc_clients` into `applications` as `RESTRICTED` (`ensureOidcAppMirrored` / `syncOidcAppsToCatalog`); list entitled OIDC portal apps.
- **`src/api/apps.ts`** — returns SAML + OIDC apps the user may launch (`protocol: SAML | OIDC`).
- **`src/oidc/router.ts`** — `GET /oauth/launch/:slug` (IdP-initiated tile launch); `/oauth/authorize` and `/oauth/resume` enforce Access Policy when `app_id` is linked.
- **`src/services/app-access-policy.ts`** — OIDC-linked apps require explicit grants (same as SAML).
- **`web/js/views-admin.js`** — OIDC tiles show **O** badge and `/oauth/launch/:slug`.
- **`src/index.ts`** — boot-time sync of SAML/OIDC apps into `applications` so Access Policy is populated after restart.

### (pending) — 2026-08-31 — Department-based dynamic groups

**Why** — DYNAMIC group type existed in schema/UI but `rule_json` was never evaluated; admins need department-wise groups that auto-add members when users are created or their department changes.

**What changed:**

- **`src/services/dynamic-groups.ts`** — parse `rule_json` (`dept_ids`), match ACTIVE employees by `dept_id`, reconcile membership add/remove.
- **`src/api/config-groups.ts`** — validate rules on create/update; block manual member edits on DYNAMIC groups; `GET /departments`, `POST /reconcile`, `POST /:id/reconcile`.
- **Hooks** — `admin-users` create + profile dept change, `bulk-user-import`, AD/Google inbound sync (batch reconcile after sync).
- **`web/js/views-stubs.js`** — New Group modal: pick departments for DYNAMIC; Edit Rule; read-only members + Reconcile.

### (pending) — 2026-08-31 — Bulk password update from CSV

**Why** — Admins need to set specific passwords for many users at once (onboarding, store rollouts) with the same AD/Google writeback as single-user reset, not the random-password bulk selection bar.

**What changed:**

- **`src/services/admin-password-reset.ts`** — shared `resetEmployeePassword()` for local account + AD/Google writeback (policy + history checks).
- **`src/services/bulk-password-update.ts`** — validate/batch CSV rows; resolve user by email or emp_id.
- **`src/api/admin-bulk-passwords.ts`** — `GET /template`, `POST /validate`, `POST /batch` (max 500 rows/chunk, 10k total).
- **`web/js/views-stubs.js`** — Universal Directory **Bulk password update** button + modal (template, validate, chunked apply, error report).
- **`web/js/api-admin.js`** — `bulkPasswordsValidate`, `bulkPasswordsBatch`, `bulkPasswordsTemplateUrl`.
- **`POST /api/admin/users/:empId/reset-password`** — refactored to use shared reset service.

**CSV columns:** `email`, `new_password` (aliases: `emp_id`, `employee_id`, `password`).

### (pending) — 2026-08-25 — Fix Slack SCIM deprovisioning (email lookup + manual retry + SCIM on edit)

**Why** — Slack stores `userName` as a workspace handle (not email); deprovision searched `userName eq email` and never found users. Existing Slack SAML apps had no SCIM token, so no DEPROVISION audit rows appeared and members stayed active in Slack after directory suspend.

**What changed:**

- **`app-scim-provision.ts`** — lookup by Slack `email eq` filter first, then `userName`; Slack deprovision uses SCIM `DELETE /Users/{id}`; lifecycle sweep runs only on apps with active SCIM config (SAML-only apps are skipped silently); manual **Deprovision from apps** can opt in to SKIPPED audit rows when SCIM is missing; Slack lookup tries `email`, `emails.value`, `email co`, `userName` filters plus POST `/Users/.search` before SKIPPED.
- **`POST /api/admin/users/:empId/deprovision-applications`** — manual retry for already-suspended users (e.g. after adding SCIM token).
- **`PUT /api/admin/saml-apps/:id/scim-config`** — update SCIM token/base URL on existing SAML apps without re-creating.
- **`web/js/views-admin.js`** — SAML **Edit** modal includes SCIM base URL + bearer token fields; list includes `scim_configured`.
- **`web/js/views-stubs.js`** — user profile drawer **Deprovision from apps** button for suspended/departed users.
- **`app-provision-log.ts`** — ensures `applications` mirror exists before SAML assertion rows (fixes empty Application column).
- Pre-built Slack wizard default base URL → `https://api.slack.com/scim/v2`.

**Ops:** Applications → SAML → Edit Slack → paste SCIM token → Universal Directory → user profile → **Deprovision from apps** → verify DEPROVISION row with `DELETE https://api.slack.com/scim/v2/Users/…` in Audit → App provisioning log.

### (pending) — 2026-08-25 — AD sync: fix zero-progress reclaim killing long LDAP imports

**Why** — After a successful 18k-user sync, incremental runs showed **FAILED** with `Reclaimed: zero-progress timeout` every ~15 minutes (0 processed). AD sync never wrote live progress during the long LDAP paged search, so the reclaim job treated active runs as stuck and killed them before import started.

**What changed:**

- **`src/services/ad-sync.ts`** — live progress heartbeats (`starting` → `connecting` → `listing` → `inbound` → `outbound`) via `updateConnectorRunProgress`, including per-page LDAP updates during 18k user fetch; **inbound cache** preloads employees + AD links (avoids 2–4 DB queries per user); **skips unchanged rows** on incremental sync; **skips repeat deprovision** for already-suspended users.
- **`src/services/user-lifecycle.ts`** — `applyDirectorySourceDisabled` no-op when user is already suspended (avoids re-running SCIM deprovision every sync).
- **`src/adapters/ad-adapter.ts`** — optional `onPage` callback during paged LDAP search.
- **`src/services/connector-run-lifecycle.ts`** — zero-progress reclaim skips runs with a recent `progressAtMs` heartbeat; timeout raised to 30 minutes.

### (pending) — 2026-08-25 — AD sync: fix ECONNRESET false failures after successful inbound import

**Why** — Incremental AD sync imported ~18k users successfully but connector runs showed **FAILED** with `read ECONNRESET` because the DC dropped the idle LDAP session during group sync or unbind.

**What changed:**

- **`src/adapters/ad-adapter.ts`** — longer LDAP op timeout (120s), `refreshConnection()`, retry paged/search on `ECONNRESET`, non-fatal disconnect when socket already closed.
- **`src/services/group-sync.ts`** — reuse inbound LDAP session (no second bind), `connectAdAdapter` (saved protocol), group sync errors are non-fatal.
- **`src/services/ad-sync.ts`** — refresh LDAP before group sync; disconnect errors no longer fail the run; PARTIAL when non-fatal group-sync warnings exist.

### 8277fda — 2026-08-25 — Pre-built Slack connector: SAML SSO + SCIM provisioning

**Why** — Slack Enterprise Grid uses SAML for SSO and SCIM for user lifecycle; the pre-built integration catalog should register both in one wizard.

**What changed:**

- **`web/js/views-stubs.js`** — Slack catalog entry is **SAML + SCIM** (was OIDC). Five-step wizard: Overview → IdP → SP (ACS from Slack admin) → SCIM (`https://api.slack.com/scim/v1` + bearer token) → Activate. Catalog card shows **SCIM** badge.
- **`POST /api/admin/saml-apps`** — optional `provisioning: true` and `scimConfig` (`baseUrl`, `bearerToken`, `deprovisionMode`) upsert `app_protocol_configs` protocol `SCIM` and set `applications.provisioning = 1`.
- **`src/services/app-protocol-config.ts`** — shared upsert for SAML mirror + SCIM config; bearer token sealed via `secret-box`.

### 8277fda — 2026-08-25 — Directory disable revokes SAML application access

**Why** — Disabling a user in Universal Directory / AD / Google must deactivate them in SAML apps (e.g. Slack), not only block new SSO assertions.

**What changed:**

- **`revokeAllUserAppAccess()`** in **`app-access-policy.ts`** — revokes all active USER app assignments and logs deprovision (SAML ACS / SCIM) per app.
- **`user-lifecycle.ts`** — directory disable, suspend, terminate, and deprovision call app access revoke.
- **`employee-state-machine.ts`** — FSM transitions to `SUSPENDED_*`, `DEPARTED`, `DEPROVISIONED` also revoke app assignments.
- **`attendance-iga/actions.ts`** — `REMOVE_ALL_APPS` uses the shared revoke helper.

**Note:** When SCIM is configured (e.g. Slack pre-built connector), deprovision calls Slack SCIM PATCH `active: false`. SAML-only apps still rely on IdP assignment revoke and SSO block. Re-enable in directory does **not** auto-restore app assignments.

### (pending) — 2026-08-25 — Audit: application user provisioning / deprovisioning log

**Why** — Admins need a dedicated audit view (like Slack SCIM integration) showing which HTTP endpoint was called when a user is provisioned into or deprovisioned from a SaaS application.

**What changed:**

- **`migrations/064_app_provision_log.sql`** — `app_provision_log` table (action, endpoint, HTTP method, status, request/response JSON).
- **`src/services/app-provision-log.ts`**, **`src/services/app-scim-provision.ts`** — write log rows; SCIM POST/PATCH/DELETE when `applications.provisioning = 1` and `app_protocol_configs` has SCIM `baseUrl` + bearer token.
- **`src/services/app-access-policy.ts`** — trigger provision on USER grant, deprovision on revoke.
- **`src/api/admin-audit.ts`** — `GET /api/admin/audit/app-provisioning` (filters + CSV export).
- **`web/js/views-admin.js`** — Audit & SSO Reports → **App provisioning log** tab.

**SCIM config** (optional, per app): `{ "baseUrl": "…", "bearerToken": "…" }` in `app_protocol_configs` protocol `SCIM` when outbound SCIM is required.

**SAML apps (Slack, etc.):** no SCIM needed — grant/revoke logs IdP assignment + SP `acs_url`; each SSO issues a `SAML_ASSERTION` row when the assertion is delivered to the ACS.

### (pending) — 2026-08-24 — AD LDAP: fix port 389 / StartTLS connectivity

**Why** — Test Connection and sync failed on port 389 when StartTLS was selected but port stayed 636, or when plain LDAP was configured but DC requires StartTLS/LDAPS.

**What changed:** **`src/services/ad-ldap-connect.ts`** — normalize protocol/port; retry configured → StartTLS :389 → LDAPS :636. **`src/services/connector-health.ts`**, **`src/services/ad-sync.ts`**, **`src/api/iga.ts`**, **`web/js/views-stubs.js`** — use fallbacks and align port with protocol on save/load.

### (pending) — 2026-08-24 — Google INBOUND: use readonly Directory API scopes

**Why** — INBOUND Google connectors failed Test Connection with `unauthorized_client` when Admin Console only delegated `admin.directory.user.readonly`; the IdP always requested the full write scope.

**What changed:** **`src/services/google-directory-config.ts`** — `googleJwtScopes()` returns `user.readonly` for INBOUND; sync/test/harvest pass connector direction. **`web/js/views-stubs.js`** — delegation hint updates for INBOUND vs outbound/bidirectional.

### 2fbed2d — 2026-08-24 — Fix connector direction not saving on edit

**Why** — Universal Directory connector edit sent `direction: INBOUND` in PUT body but `PUT /api/iga/connectors/:id` never updated the `direction` column, so sync stayed BIDIRECTIONAL.

**What changed:** **`src/api/iga.ts`** — persist `direction` (and validate via `connectorUpdateSchema`) on connector update.

### 75cf9fc — 2026-08-24 — AD sync: merge duplicate rows when email matches

**Why** — Split repair created AD-* placeholder rows (`sam@ad-sync.local`) alongside existing Google/HR rows (`sam@lenskart.in`), showing two directory profiles for one mailbox.

**What changed:** **`src/services/ad-sync.ts`** — email match merges onto existing row; redirect AD-* sam links to canonical sam@domain row; post-sync cleanup absorbs placeholder duplicates via `absorbPlaceholderEmployee`.

### 29e1dc7 — 2026-08-24 — AD sync: keep one row per sAMAccountName across re-sync

**Why** — After split repair, email-first emp_id resolution re-merged ~5.5k AD accounts onto ~12.5k shared employee rows on the next sync (18056 AD links vs 12500 "With AD").

**What changed:** **`src/services/ad-sync.ts`** — resolve existing AD link by sAMAccountName before email match; skip email merge when another AD account already owns that row. **`web/js/views-stubs.js`** — primary stat shows AD account count (18056), subtitle shows employee row count.

### (pending) — 2026-08-24 — AD sync: one directory row per AD account

**Why** — Sync reported 18k AD accounts "linked" but Universal Directory showed ~12k "With AD" because many AD users shared one `emp_id` (duplicate/junk `employeeID` values like Finance, Lkst244).

**What changed:**

- **`src/services/ad-sync.ts`** — resolve emp_id per sAMAccountName (`AD-<hash>`); split repair for emp_ids with multiple AD links; sync summary shows AD account vs directory counts.
- **`src/api/admin-users.ts`**, **`web/js/views-stubs.js`** — stats include `adAccounts` (total AD identity links).

### (pending) — 2026-08-24 — AD inbound: import disabled accounts and dedupe employeeID

**Why** — ~5k AD users were counted as "skipped" because disabled accounts were never inserted into `employees`; shared/bad `employeeID` values (e.g. `Finance`) caused multiple AD users to collide on one IdP row.

**What changed:** **`src/services/ad-sync.ts`** — import new disabled AD users as `SUSPENDED_AUTO` with DISABLED identity link; duplicate `employeeID` across different sAMAccountNames uses `AD-<hash>` emp_id; recover duplicate `email_corp` on insert by linking existing row.

### (pending) — 2026-08-24 — AD sync: skip emp_id migration on primary-key collision

**Why** — Inbound repair tried to rename `AD-XXXX` placeholder rows to AD `employeeID` values (`Finance`, `Lkst244`, …) that already belonged to another employee, causing duplicate-key errors and PARTIAL sync runs.

**What changed:** **`src/services/ad-sync.ts`** — `tryMigrateEmpId` skips when the target emp_id is taken by a different email; merges duplicate placeholder rows when email matches; only logs unexpected errors.

### (pending) — 2026-08-23 — Docker build: bump Alpine python3 apk pin

**Why** — Alpine 3.22 moved `python3` to `3.12.14-r0`; pinned `3.12.13-r0` caused `apk add` to fail in CI (`breaks: world[python3=3.12.13-r0]`).

**What changed:** **`Dockerfile`** builder stage — `python3=3.12.14-r0`.

### (pending) — 2026-08-23 — AD sync: always search nested OUs when Sync OUs blank

**Why** — With **Include sub-OUs** unchecked (or LDAP scope `one`), sync only read immediate children of Base DN — users in deeper OU trees were skipped.

**What changed:** `resolveAdLdapScope()` forces subtree (`sub`) search when Sync OUs is blank; sync run summary shows LDAP bases and scope; agent matches same rules.

### (pending) — 2026-08-23 — Portal disable propagates to AD via connector config

**Why** — Disabling a user in the Universal Directory left the AD account enabled; outbox worker only used env-based LDAP credentials (not Directory Sync connector config), and AD disable failed when the Disabled OU was missing.

**What changed:**

- **`src/services/connector-adapters.ts`** — load AD adapter from active connector `config_json`; immediate portal→AD disable/enable on suspend/unsuspend.
- **`src/services/outbox-worker.ts`** — resolve AD/LDAP adapter from connector DB when env vars unset; update `identity_links` after DISABLE/ENABLE.
- **`src/adapters/ad-adapter.ts`** — UAC disable succeeds even if Disabled OU move fails.

### (pending) — 2026-08-20 — AD sync: match by UPN first when email updated in AD

**Why** — Users with valid `userPrincipalName` in AD were skipped when `employeeID` matched an IdP row but `email_corp` differed (email updated in AD but not synced).

**What changed:** `resolveEmpIdForAdUser` prefers UPN/mail match before employeeID; refreshes `email_corp` from AD instead of skipping; profile backfill resolves AD user by employeeID or existing sAM link; sync diagnostic shows sample user with UPN + API build tag.

### (pending) — 2026-08-19 — AD multi-UPN suffixes and optional employeeID import

**Why** — Lenskart AD uses many UPN suffixes (`lenskart.com`, `lenskart.in`, `fos.lenskart.in`, `dealskart.in`, …); inbound sync dropped users without `employeeID` and only matched a single default domain.

**What changed:**

- **`src/services/ad-directory-config.ts`** — `parseAdUpnDomains`, `resolveUpnSuffixForProvision`; `resolveAdCorporateEmail` accepts UPN from AD as-is and multiple fallback domains.
- **`src/services/ad-sync.ts`**, **`src/adapters/ad-adapter.ts`**, **on-prem agent** — outbound provision uses per-employee email domain; connector UI **UPN suffixes** textarea (one per line).
- Inbound import no longer requires `employeeID` — links via sAMAccountName + `AD-<hash>` emp_id when needed.

### (pending) — 2026-08-19 — AD inbound: broader email matching and With AD stats

**Why** — Many AD users lack a populated `mail` attribute; Universal Directory under-counted AD links (ACTIVE-only stats).

**What changed:** `resolveAdCorporateEmail` (mail → UPN → sAM@domain); import filter accepts `employeeNumber`; **With AD** stat includes disabled AD links; agent uses same rules.

### `2e7309d` — 2026-08-18 — Directory disable propagation and 24h auto-deprovision

**Why** — Disabling a user in AD/Google or the Universal Directory did not reliably block portal access immediately; suspended users stayed visible in the application indefinitely.

**What changed:**

- **`src/services/user-lifecycle.ts`** — `applyDirectorySourceDisabled` / `applyDirectorySourceEnabled` (FSM + session revoke); `deprovisionUser`; bulk suspend uses FSM (`ilg_state_since` tracked).
- **`src/services/deprovision-scheduler.ts`** — every 5 min, deprovisions `SUSPENDED_AUTO` / `SUSPENDED_HR` / `DEPARTED` users after **`general_settings.deprovision_after_minutes`** (Settings → General; default **30**; env fallback).
- **`src/services/ad-sync.ts`**, **`google-sync.ts`** — inbound disable calls lifecycle helper; inbound enable no longer overwrites admin suspend.
- **`src/fsm/states.ts`** — allow `SUSPENDED_AUTO → DEPROVISIONED`.
- **`src/api/admin-users.ts`** — bulk disable/delete use lifecycle service (sessions revoked, outbox enqueued).
- **`src/index.ts`** — starts deprovision scheduler on boot.

**Ops:** Set AD/Google connector sync schedule to `every:15m` so directory disables propagate within ~15 minutes.

### `4a69902` — 2026-08-18 — AD sync: LDAP pagination and outbound provision guard

**Why** — Inbound sync returned at most 1000 AD users (server `MaxPageSize`); bidirectional runs marked PARTIAL because outbound tried to provision AD accounts for Google-only IdP employees (~2700 failures).

**What changed:**

- **`src/adapters/ad-adapter.ts`**, **`connectors/ad-agent/src/ad-ldap.ts`** — paged LDAP search (900/page); filter built-in/system accounts (`krbtgt`, Guest, critical system objects).
- **`src/services/ad-directory-config.ts`** — `inboundAdUserLdapFilter`, `isImportableAdDirectoryUser`, `employeeEligibleForAdProvision`.
- **`src/services/ad-sync.ts`**, **on-prem agent** — skip auto-provision for Google-only employees (still link existing AD accounts); clearer inbound/outbound run summary; agent `allowCreate` flag on outbound plan.

### (pending) — 2026-08-18 — AD multi-OU sync and all-user directory import

**Why** — AD connectors only searched a single base (often the provision OU first), so operators could not sync multiple OUs or the full domain from the Directory Sync UI.

**What changed:**

- **`src/services/ad-directory-config.ts`** — `syncOrgUnits`, `syncUsers`, `includeSubOrgUnits` scope resolver (mirrors Google).
- **`src/adapters/ad-adapter.ts`** — inbound LDAP searches all scoped OUs, merges + dedupes; provision OU no longer used as implicit import base.
- **`src/services/ad-sync.ts`**, **`connector-health.ts`**, **on-prem agent** — scope-aware user listing; Test Connection reports matched user count.
- **`web/js/views-stubs.js`** — AD / AD Agent **Sync scope** tab: Sync OUs, Sync Users, Include sub-OUs, Sync Groups.

### (pending) — 2026-08-17 — Boot-time schema repair for migration tracking drift

**Why** — `default_relay_state` still missing at runtime when migration 063 was recorded without DDL, or when `SKIP_MIGRATIONS_ON_BOOT=true` skips the migrate runner entirely.

**What changed:**

- **`src/db/schema-repair.ts`** — after migrations (always, including skip mode), idempotently adds `saml_service_providers.default_relay_state` when absent.
- **`src/db/migrate-boot.ts`** — calls `repairSchemaDrift()` on every API boot.

### (pending) — 2026-08-17 — Heal schema drift for idempotent migrations on boot

**Why** — `default_relay_state` still missing at runtime: migration 063 was recorded in `lilg_schema_migrations` but the column was never created; the runner skipped 063 on checksum match.

**What changed:** **`src/db/migrate.ts`** — already-applied idempotent (`information_schema`) migrations are re-run on every boot (safe no-op when schema is correct).

### (pending) — 2026-08-17 — Fix Docker build: Alpine python3 apk pin

**Why** — GitLab `build-prod` failed: Alpine 3.22 moved `python3` to `3.12.14-r0`; Dockerfile still pinned `3.12.13-r0`.

**What changed:** **`Dockerfile`** — bump builder-stage `python3` apk pin to `3.12.14-r0`.

### (pending) — 2026-08-17 — Repair missing saml_service_providers.default_relay_state column

**Why** — K8s API pods started but `/api/apps` crashed: code expects `default_relay_state` but migration 063 never created the column (skipped checksum row, or image/code mismatch).

**What changed:**

- **`migrations/064_saml_default_relay_state_repair.sql`** — idempotent add of `default_relay_state` when missing.
- **`src/db/migrate.ts`** — on checksum mismatch, re-apply migrations that use `information_schema` idempotent DDL instead of skipping.

### (pending) — 2026-08-14 — Harden boot migrations for legacy MySQL (062/063 + preemptive compat)

**Why** — API pods still crash-looped when the running image predated the 062 fix, or when the next migration (`063`) hit the same `IF NOT EXISTS` parse error on production MySQL.

**What changed:**

- **`migrations/062_ad_object_guid.sql`** — idempotent `information_schema` checks; column add without `AFTER last_name` (safer when column order differs).
- **`migrations/063_saml_default_relay_state.sql`** — same idempotent pattern (replaces `ADD COLUMN IF NOT EXISTS`).
- **`src/db/migrate.ts`** — migrations containing `IF NOT EXISTS` DDL run through compat mode **up front** (no failed batch attempt first); `CREATE INDEX IF NOT EXISTS` still handled statement-by-statement.

### (pending) — 2026-08-14 — Fix migration 062 on MySQL without CREATE INDEX IF NOT EXISTS

**Why** — API pods crash-looped on boot: `062_ad_object_guid.sql` used `CREATE INDEX IF NOT EXISTS`, which the production MySQL version rejects (ER_PARSE_ERROR).

**What changed:**

- **`migrations/062_ad_object_guid.sql`** — idempotent `information_schema` checks (same pattern as `014_*`).
- **`src/db/migrate.ts`** — compatibility retry also handles `CREATE INDEX IF NOT EXISTS` on older MySQL.

### `8656f25` — 2026-08-13 — SAML default redirect URL (RelayState) per application

**Why** — Admins need to configure a post-login landing URL for SAML apps (e.g. Autodesk deep link). OIDC already has redirect URIs; SAML had no equivalent for IdP-initiated launch.

**What changed:**

- **Migration `063_saml_default_relay_state.sql`** — `saml_service_providers.default_relay_state`.
- **`src/saml/launch-url.ts`** — `resolveSamlRelayState`, `samlLaunchPath`.
- **`/saml/launch/:slug`** — uses SP default RelayState when the browser omits `?RelayState=`.
- **`GET /api/apps`** — `launchUrl` includes configured RelayState.
- **Admin UI** — SAML register/edit modals and integration wizard expose **Default redirect URL (RelayState)**.

### `8656f25` — 2026-08-13 — Autodesk SSO: AD objectGUID + firstName/lastName in SAML assertions

**Why** — Autodesk SSO requires case-sensitive SAML attributes `firstName`, `lastName`, `email`, and `objectGUID`. The IdP sent `email` but not `objectGUID`; AD sync did not populate `first_name`/`last_name` or store AD GUIDs.

**What changed:**

- **Migration `062_ad_object_guid.sql`** — `employees.ad_object_guid` (VARCHAR 36).
- **`ad-sync.ts` / AD agent** — import `givenName`, `sn`, and `objectGUID` from AD; persist on employee rows.
- **`src/saml/types.ts`** — `objectGUID` in `DEFAULT_ATTRIBUTE_MAP`; `ad_object_guid` mappable field.
- **`src/saml/idp.ts`** — soft-fill `firstName`/`lastName` from `full_name` when directory attrs are missing.

### `d592c2f` — 2026-08-11 — AD agent sync: fix HTTP 500 on large inbound payload

**Why** — Sync failed with `Request failed with status code 500` when the agent posted 1300+ AD users; full LDAP `*` attributes exceeded the IdP `express.json` 1 MB limit.

**What changed:**

- **`connectors/ad-agent`** — LDAP import fetches only sync-needed attributes; inbound POST sends slim user objects (no spread of full entry).
- **`src/index.ts`** — `/api/internal/ad-connector` uses 32 MB JSON limit (mounted before global 1 MB parser).
- **Agent API client** — error messages include IdP response body for easier diagnosis.

### `d592c2f` — 2026-08-10 — Email OTP: longer TTL + clearer login errors

**Why** — Prod users saw “expired” MFA failures when corporate email delivery was slow; the 5-minute TTL started at send-click and the login error was generic (same as wrong TOTP).

**What changed:**

- **`mfa-otp.ts`** — OTP TTL **15 minutes**; store code in Redis only **after** email/SMS delivery succeeds.
- **`mfa.ts` / `local-auth.ts`** — `verifyAnyMfaCodeDetailed` returns specific errors (wrong email/SMS code, expired OTP, vs authenticator).
- **Login MFA UI** — email/SMS send confirmation mentions 15-minute validity.

### `63de512` — 2026-08-10 — Fix Google portal OAuth invalid_client from mixed credentials

**Why** — Prod login failed with `invalid_client` when DB stored Client ID but Client Secret fell back to a different env/Vault pair.

**What changed:**

- **`google-oidc-config.ts`** — resolve Client ID + Secret as a pair; never mix DB id with unrelated env secret.
- **`config-general-settings.ts`** — reject Client ID change without re-pasting secret; expose `credentialPairMismatch` in GET.
- **Portal sign-in UI** — warn when credentials look mismatched.

### `b872ea4` — 2026-08-10 — Sync run CSV export (synced vs failed users)

**Why** — Sync history showed aggregate OK/FAILED counts but no way to see which users succeeded or failed.

**What changed:**

- **`connector-run-export.ts`** — build CSV from `connector_runs.payload.userResults`; fallback parses legacy `error_summary`.
- **`google-sync.ts`** — record per-user sync result during inbound import; persist in run `payload`.
- **`GET /api/iga/connectors/:id/runs/:runId/export`** — download CSV (Excel-compatible).
- **Directory Sync UI** — Export button on Sync history modal; live **Progress / Error** column with 5s auto-refresh while RUNNING (reads `connector_runs.payload`).

### `6dcccb9` — 2026-08-10 — Harden connector sync recovery (force reclaim + auth error handling)

**Why** — Sync still blocked after Aug 4: zombie `RUNNING` rows, manual Sync did not clear them until deploy, and Google auth/setup errors left runs stuck with 0 processed.

**What changed:**

- **`connector-run-lifecycle.ts`** — reclaim zero-progress runs after 15m; **force-reclaim all active runs** on manual Sync (not scheduler).
- **`google-sync.ts`** — wrap auth/setup in try/catch so failed runs always mark `FAILED`.
- **`index.ts`** — reclaim stale runs on API boot.
- **`POST /api/iga/connectors/:id/runs/reclaim`** — admin endpoint to clear stuck runs.
- **Directory Sync UI** — re-enable Sync button after trigger completes.

### `4d7856b` — 2026-08-10 — Reclaim stale connector sync runs blocking scheduler

**Why** — After an API pod restart (K8s rollout), `connector_runs` rows stayed `RUNNING` with 0 processed items. The scheduler treats any active run as a lock, so Google/AD sync stopped on prod and preprod from Aug 4 onward.

**What changed:**

- **`src/services/connector-run-lifecycle.ts`** — mark `RUNNING` / `PENDING_AGENT` runs older than 3h as `FAILED` with a reclaim message.
- **`connector-sync-scheduler.ts`** — reclaim stale runs each tick; treat `PENDING_AGENT` as active.
- **`connector-dispatcher.ts`** — reclaim + reject duplicate manual sync with HTTP 409 when a non-stale run is still active.

### `e27a2aa` — 2026-08-10 — Fix AD agent API blocked by internal token middleware

**Why** — On-prem AD connector heartbeats returned `403 Invalid or missing X-Internal-Token` because `/api/internal` was mounted before `/api/internal/ad-connector`, so Express routed agent calls through the wrong middleware.

**What changed:**

- **`src/index.ts`** — mount `/api/internal/ad-connector`, `/saml`, and `/radius` **before** the catch-all `/api/internal` router.

### `dc1915e` — 2026-08-09 — Migration: create missing `adapter_outbox` table

**Why** — Production logs showed `ER_NO_SUCH_TABLE` every 5s from the outbox worker; the table existed in `schema.sql` but was never shipped as a numbered migration, so migration-only databases never created it.

**What changed:**

- **Migration `060_adapter_outbox.sql`** — `CREATE TABLE IF NOT EXISTS adapter_outbox` (poll index, op enum, status lifecycle columns) aligned with `src/db/schema.sql`.

### (pending) — 2026-08-05 — Fix portal outbound email delivery

**Why** — Test notifications and MFA OTP emails failed silently or could not resolve recipients by corporate email.

**What changed:**

- **`POST /api/admin/notifications/test`** — resolve recipients via `email_corp` / `email_personal` (not nonexistent `employees.email`); return SMTP/API error to the UI instead of always `{ success: true }`.
- **`POST /api/admin/users/mfa-delivery/test`** — send a test message using current SMTP/API settings; **Send test email** button on Strong Auth → OTP delivery channels.
- **`deliverEmail`** — require STARTTLS on port 587 (common relay requirement).

### (pending) — 2026-08-05 — Directory Sync: download AD agent package from console

**Why** — Admins need a one-click way to get the on-prem connector with installation documentation.

**What changed:**

- **`GET /api/iga/connectors/ad-agent-package.zip`** — authenticated admin download (source, built `dist/`, scripts, `README.md`).
- **`connectors/ad-agent/README.md`** — full install guide (config, Node/EXE run, scheduled task, NSSM service).
- **Directory Sync UI** — **Download AD Agent** in page header, sources toolbar, empty state, AD Agent connector modal, and per-row **Agent ZIP** link.
- **`Dockerfile`** — builds and ships `connectors/ad-agent` for production downloads.

### (pending) — 2026-08-05 — AD agent: group sync + Windows install scripts

**Why** — Agent sync should mirror AD security groups into IdP Groups; IT needs a supported way to run the agent at boot on Windows servers.

**What changed:**

- **`POST /api/internal/ad-connector/jobs/:runId/groups`** — agent uploads group + member snapshot; IdP applies via `processAdGroupsFromAgent`.
- **Agent v1.1.0** — inbound sync now includes group harvest (respects connector **Sync Groups** scope; blank/`*` = up to 200 security groups).
- **`connectors/ad-agent/scripts/`** — `install-scheduled-task.ps1` (recommended, no extra deps), `install-service-nssm.ps1` (true Windows Service via NSSM), `uninstall.ps1`.

### (pending) — 2026-08-04 — Active Directory on-prem agent connector (HTTPS :443)

**Why** — Cloud IdP cannot reach AD LDAP through firewalls; customers need bidirectional directory sync with AD credentials kept on-premises.

**What changed:**

- **Migration `059_ad_agent_connector.sql`** — `connector_type` adds `AD_AGENT`; `connector_runs.status` adds `PENDING_AGENT`.
- **`src/api/internal-ad-connector.ts`** — agent API at `/api/internal/ad-connector/*` (X-Connector-Id + X-Agent-Token).
- **`src/services/ad-agent-sync.ts`** — queue/claim/complete agent sync jobs; heartbeat → connector health.
- **`connectors/ad-agent/`** — Windows Node agent (`lilg-ad-connector.exe` via `npm run package:win`); local `config.json` holds AD LDAP settings.
- **Directory Sync UI** — new source type **Active Directory (Agent)**; one-time agent token on create.
- **Dispatcher** — `AD_AGENT` connectors queue jobs for the agent instead of direct LDAP from the API.

### (pending) — 2026-08-04 — Login session check on stale MFA URLs (back button / new tab)

**Why** — Browser Back or a second tab to `/login?mfa_challenge=…` re-prompted MFA even when the portal session was already valid.

**What changed:**

- **`web/js/views-end-user.js`** — always call `/api/me` on `/login` first; redirect home when session exists; `location.replace` after auth success; bfcache `pageshow` handler.
- **`web/js/app.js`** — unauthenticated `/` redirect uses `replace` (not `href`).

### (pending) — 2026-08-04 — MFA enroll session TTL + Directory Sync JSON hardening

**Why** — MFA setup expired after 10 min while users scanned QR; Directory Sync showed cryptic `Unexpected token` when API/proxy returned non-JSON.

**What changed:**

- **`MFA_ENROLL_CHALLENGE_TTL_S` (1 h)** — sliding refresh on enroll / confirm / defer; Google OIDC + password login paths.
- **Login UI** — persist `enroll_challenge` in URL; "Sign in again" on expiry.
- **`src/utils/json-safe.ts`** — sanitize connector error strings in API responses.
- **`web/js/api.js`** — safe JSON parse with readable errors; **`syncConnector`** API helper.

### (pending) — 2026-08-03 — Connector sync schedule presets + in-process scheduler

**Why** — Admins needed simple interval choices (15 min, 1 hr, custom) instead of raw cron only; stored schedules were not auto-run.

**What changed:**

- **`src/utils/sync-schedule.ts`** — parse/validate `every:15m` interval presets, custom intervals, and 5-field cron; due-check from `last_sync_at`.
- **`src/services/connector-sync-scheduler.ts`** — 60s tick with Redis sched lock; triggers directory sync for due connected connectors.
- **Directory Sync UI** — Edit connector modal: dropdown presets (15m / 30m / 1h / 6h / 12h / 24h), custom interval, custom cron, or Manual; table shows friendly labels.
- **API** — `syncSchedule` validated on connector create/update.

### `6608b69` — 2026-08-02 — Migrations run on boot; skip already-applied

**Why** — Standalone migrate Job/image was easy to mis-tag; pods with `SKIP_MIGRATIONS_ON_BOOT=true` never applied pending schema (053/055), leaving Applications / Attendance broken.

**What changed:**

- Multiverse values + Helm chart default: `SKIP_MIGRATIONS_ON_BOOT=false` / `migrations.job=false` so API applies pending migrations on boot.
- Runner already skips names in `lilg_schema_migrations`; logs now report applied vs skipped counts.
- Multi-replica safe via existing `GET_LOCK('lilg_migrations')`.

### (pending) — 2026-08-01 — Attendance IGA evaluation mode (daily vs consecutive)

**Why** — Policies need to choose daily live punch evaluation vs only acting on users who have not punched for N consecutive days (and only consume that N-day punch feed). Docker builds failed because the API referenced `evaluation_mode` without the type/mapper/migration on GitLab main.

**What changed:**

- **Migration `054`** — `attendance_iga_config.evaluation_mode` (`DAILY_LIVE` | `CONSECUTIVE_ABSENT`).
- **Types/config** — `AttendanceIgaConfig.evaluation_mode` + mapper/create wiring.
- **Rules** — consecutive mode skips `NO_PUNCH_TODAY`; Truein/SFTP lookback uses the N-day window and merges all days.
- **Policy UI** — evaluation mode + 3/5/7 (or custom) absent-day window.

### (pending) — 2026-08-01 — Application-level MFA for critical apps

**Why** — Portal session reused at SAML/OIDC launch meant IT could not force MFA for high-risk applications after login.

**What changed:**

- Migration **`055_critical_app_mfa.sql`** — `applications.require_mfa`, `mfa_step_up_max_age_seconds`; policy keys `critical_app_mfa`, `critical_app_mfa_max_age_seconds`.
- **Strong Auth** — “Push application MFA” kill-switch + per-app checkboxes; SAML app modal “Critical application — require MFA at launch”.
- **Enforcement** — SAML launch/SSO + OIDC authorize require fresh MFA (Redis `idp:mfa-fresh:{sessionId}`); `POST /auth/session/mfa-challenge` for in-session step-up.
- Asset cache `2026-08-01-app-mfa`.

### (pending) — 2026-08-01 — Attendance IGA enterprise job/day rollback UX

**Why** — IT could not see row checkboxes when viewing “All” (mostly already rolled back), and undoing a full import/evaluate run required tedious multi-select.

**What changed:**

- **`GET …/executions`** — returns `jobs[]` (recent import runs with open/rolled counts); filter `importRunId`; list limit up to 1000.
- **`POST …/executions/rollback-job`** — complete undo for one `importRunId` (confirm required, max 2000).
- **`POST …/rollback-matching`** — accepts `importRunId`.
- **Executions UI** — default Rollback = Not rolled back; sticky Select all + Rollback selected; Rollback day; Complete job rollback panel (View / Rollback job); CSV + filter matching retained.
- Asset cache `2026-08-01-aiga-rb3`.

### (pending) — 2026-08-01 — Attendance IGA rollback by email

**Why** — Ops roll back by corporate email as often as emp_id; history needed email visible.

**What changed:**

- **CSV / bulk-rollback** — accept `email` / `email_id` / `email_corp` (resolve via `employees.email_corp` / `email_personal`).
- **Export CSV** — includes `email` column.
- **UI** — Executions employee cell + Rollbacks history show email; CSV placeholder documents email column.
- Asset cache `2026-08-01-aiga-rb2`.

### `3c45a78` — 2026-08-03 — Attendance IGA global exclusion list

**Why** — Ops needed a single email-based skip list across all revoke policies so VIP / exception users are never auto-suspended.

**What changed**
- Migration **`058_attendance_iga_global_exclusions.sql`** — `attendance_iga_global_exclusions` (email, optional `emp_id`, notes).
- **`src/services/attendance-iga/global-exclusions.ts`** — list/add/import/remove + pipeline lookup.
- **`evaluateIgnoreRules()`** — skips employees on global list before per-policy exclusions.
- **Admin API** — `GET/POST/DELETE /global-exclusions`, `POST /global-exclusions/import`.
- **UI** — Attendance IGA **Global Exclusions** tab (add email, CSV import, remove).

### `2573fe7` — 2026-08-03 — MFA reset in user profile + defer without password re-prompt

**Why** — Admins needed Reset MFA on the Directory user MFA tab even when MFA shows disabled; skipping MFA enrollment sent users back to the password step despite already authenticating.

**What changed**
- **`POST /api/admin/users/:empId/mfa/reset`** — clears MFA secrets, grace window, and re-enforces enrollment.
- **User profile MFA tab** — Reset MFA button shown for disabled and enabled users.
- **`POST /auth/local/login/mfa-enroll/defer`** — always issues a session (local or Google); no password re-prompt.
- **Google OIDC enroll redirect** — passes `grace_active` / `grace_hours` to the login page.
- **`src/auth/mfa-grace.ts`** — shared Redis grace helpers.

### (pending) — 2026-08-01 — Helm chart + HA/PRD/deploy docs in repo

**Why** — Keep deployment guides, PRD, SSO rollout decks, and a starter Helm chart with the IdP source for Lenskart GitLab review.

**What changed**
- **charts/lilg/** — starter Helm chart (API/worker, migrate Job, ExternalSecrets, HPA/PDB, Ingress).
- Docs: Deployment Guide (RDS/ElastiCache/Helm), HA architecture DOCX/MD updates, PRD, SSO rollout PPTX.

### (pending) — 2026-08-01 — Branding logo upload

**Why** — Admins need to upload a login logo from the portal, not only paste an external URL.

**What changed**
- Migration **`057_branding_logo_upload.sql`** — `branding_settings.logo_data` / `logo_mime` (DB-backed for multi-replica).
- **`POST/DELETE /api/admin/branding/logo`**, **`GET /api/public/branding/logo`**.
- **Admin → Branding & Login** — Upload logo / Remove logo (PNG, JPEG, WebP, GIF ≤ 400 KB); URL field still supported.

### (pending) — 2026-08-01 — Admin MFA opt-in via Strong Auth policy

**Why** — Administrator MFA was hard-forced (operators could not defer enrollment; `enforce_for_admins` defaulted on). It should follow policy only.

**What changed**
- **`src/auth/local-auth.ts`** — removed hard-coded “operators cannot defer”; `enforce_for_admins` defaults to **off**.
- Migration **`056_mfa_admins_policy_opt_in.sql`** — sets `mfa_policy.enforce_for_admins` to false (re-enable under Strong Auth Methods if needed).
- **Strong Auth UI** — clearer opt-in wording for “Enforce MFA for administrators”.

### (pending) — 2026-08-01 — Light login page + portal branding logo/accent

**Why** — Login needed a consistently light background with readable dark type, and the logo/accent must come from Admin → Branding & Login (not hard-coded).

**What changed**
- **`GET /api/public/branding`** — unauthenticated read of safe branding fields for `/login`.
- **`web/js/views-end-user.js`** — hydrates org name, logo URL, accent, hero copy, favicon, optional bg/CSS; light shell on all login steps.
- **`web/css/styles.css`** — always-light login background; white card; text/buttons use `--login-accent` (default `#0f4c81`).
- **`web/js/views-stubs.js`** — Branding preview mirrors light login + live logo.
- Cache bump `2026-08-01-login-light`.

### `a611239` — 2026-07-31 — Optional Google/AD/HRMS env for portal-first K8s boot

**Why** — Multiverse pods configure Google OIDC / AD / HRMS from the portal; requiring them in Vault blocked boot. Redis TLS AUTH URLs also failed strict `z.string().url()`.

**What changed:**

- **`src/config.ts`** — `GOOGLE_*`, `AD_*`, `HRMS_*` optional at boot; `REDIS_URL` accepts `redis://` / `rediss://` (encode special chars in password).
- **`src/services/outbox-worker.ts`** — register Google/AD adapters only when env credentials present.
- **`src/services/ad-auth.ts`** — clear error when AD host missing.

### `7922fc9` — 2026-07-31 — Multiverse prod values + 15y SAML keys for Vault

**Why** — Production cutover on `lk-multiverse-platform-eks` (`idp.lenskart.com`) needs a commit-ready Helm values overlay, Vault key checklist, and offline 15-year SAML signing material (not in-pod auto-keygen).

**What changed:**

- **`deploy/multiverse/values-lk-multiverse-platform-eks.yaml`** — Multiverse chart values: RDS `idp-prod-mysql…`, Redis TLS primary node, SQS FIFO, Vault Agent path `multiverse/config/idp`, internal ALB + ACM.
- **`deploy/multiverse/vault-multiverse-config-idp.template.env`** — Vault secret key template (placeholders only).
- **`scripts/generate-saml-idp-keys.sh`** — openssl RSA-2048 self-signed cert (default CN `idp.lenskart.com`, 5475 days); writes key/cert + `saml-signing.vault.json`; does not patch `.env`.
- **`.gitignore`** — `.saml-idp-keys/`, `*.vault.json`.
- **§11.2** — Multiverse + Vault Agent notes; EC2 config unchanged.

### `27e55bd` — 2026-07-30 — Security findings IDP-01 … IDP-06

**Why** — Penetration-test findings: unauthenticated local-admin status disclosure, weak PKCE/OIDC advertising, public admin API surface in JS, cookie/SameSite questions, Express `X-Powered-By`.

**What changed:**

- **IDP-01** — `GET /api/admin/local-users/status` requires SUPER_ADMIN; login uses `GET /auth/local/bootstrap-status` (boolean only) + `POST /auth/local/bootstrap`.
- **IDP-02** — OIDC discovery / authorize / token accept **S256 PKCE only** (plain rejected).
- **IDP-03** — Discovery no longer advertises `token_endpoint_auth_methods_supported: none`; public clients still work with `none` + mandatory S256 PKCE.
- **IDP-04** — Split `web/js/api-admin.js`; gate admin JS behind session; `app.js` lazy-loads admin modules after auth.
- **IDP-05** — Confirmed/enforced app session cookie `SameSite=Lax` via `clearSessionCookie` helper (CF cookies out of app control).
- **IDP-06** — `app.disable('x-powered-by')`.

### `0331420` — 2026-07-30 — Fix SAML resume “Could not complete SSO”

**Why** — After Google/local login, `/saml/resume/<id>` showed “Could not complete SSO”: resume built a fake request with `{...req}`, which drops Express methods (`req.get`, etc.) and breaks assertion issuance. Pending Redis keys were also deleted before assertion succeeded, so retries expired immediately.

**What changed:**

- **`/saml/resume/:pendingId`** — replay stored AuthnRequest on the live `req` (swap/restore `query`/`body`); delete Redis pending only after 2xx assertion; surface assertion error detail in HTML.
- **`issueAssertion`** — HTML error pages when `Accept: text/html` (SP unknown, employee missing, assertion throw).

### `94ed822` — 2026-07-30 — Fix SP-initiated SAML → Google hang

**Why** — App SSO (SAML) → Google account chooser left the browser spinning: login waited on `/api/me` before showing MFA, and Google callback post-auth gates could stall the redirect off `accounts.google.com`.

**What changed:**

- **Login UI** — if `mfa_challenge` / `enroll_challenge` present, skip session check; `/api/me` short-circuit has 3s abort.
- **Google callback** — 8s budget on MFA/adaptive gates (fail-open); `303` redirects toward `/login` or `/saml/resume/...`.
- **SAML resume** — Redis/assertion errors return HTML instead of hanging/opaque JSON.

### `a9396b7` — 2026-07-30 — Fix login/MFA hang (Redis rate-limit + OTP input)

**Why** — After Redis-backed rate limiting, MFA Verify and Google login could hang when Redis was slow/reconnecting; MFA `type=password` also invited password-manager interference.

**What changed:**

- **Rate limit** — 250ms Redis budget then fail-open; Redis client `connectTimeout`/`commandTimeout` 2s.
- **OTP UI** — `type=text` + CSS disc mask (`otp-masked`); ignore password managers; 15s client abort on Verify.
- **Google OIDC** — timeouts on config lookup and id_token/JWKS verify so redirects cannot stall indefinitely.

### `71ad805` — 2026-07-30 — Checkmarx remediation (SCA + IaC + secrets)

**Why** — Checkmarx scan on `import-main` reported High/Medium issues in npm SCA, Docker/IaC, and hardcoded compose secrets (SAST was clean).

**What changed:**

- **SCA** — `nodemailer` → `^9.0.3` (+ `disableFileAccess`/`disableUrlAccess`); `overrides.brace-expansion` → `5.0.8`.
- **Dockerfile** — pin base `node:22.17.1-alpine3.22` and apk package versions.
- **Compose** — remove hardcoded MySQL passwords (require `MYSQL_*` from `.env`); add `security_opt`, `cap_drop`/`cap_add`, memory limits, worker healthchecks; pin mysql/redis/localstack tags; bind local compose ports to `127.0.0.1`.
- **Bootstrap** — `fix-and-start.sh` / `env.*.example` ensure `MYSQL_*` for existing volumes.

**Residual (mark Not Exploitable in Checkmarx if needed):** Container Security CVEs inside upstream `mysql` / `localstack` / `node` images; privileged host ports `:443` / `:1812` on `docker-compose.dev.yml` (Cloudflare + RADIUS).

### `cb73263` — 2026-07-28 — Multi-replica K8s safety (migrations, rate limit, sched locks)

**Why** — Running multiple API replicas on Kubernetes must not race migrations, under-enforce login rate limits, or duplicate in-process scheduler work, while docker-compose (no new env vars) stays behavior-compatible.

**What changed:**

- **Migrations** — `src/db/migrate-cli.ts` for K8s Jobs; `SKIP_MIGRATIONS_ON_BOOT` → `config.app.skipMigrationsOnBoot` + `maybeRunBootMigrations()`; MySQL `GET_LOCK('lilg_migrations', 120)` in `runMigrations()`.
- **Rate limit** — Redis fixed-window Lua counter (`idp:rl:*`); fail-open on Redis errors; same `rateLimit({ max, windowMs, keyFn })` signature.
- **Schedulers** — `withSchedLock` (`src/utils/sched-lock.ts`) wraps attendance-iga, access-request-expiry, and connector-health ticks (interval + boot-time).
- **Verified** — `ensureSamlKeys()` returns when PEM env vars set; `ensureOidcKeys()` reuses SAML key when SAML enabled.

### `1cb6cec` — 2026-07-28 — Lifecycle report includes FSM / Attendance IGA transitions

**Why** — Identity & Access → Lifecycle only read `lifecycle_events` (admin suspend/terminate). Attendance IGA writes `state_transitions`, so the report stayed empty.

**What changed:**

- **`GET /api/admin/reports/lifecycle`** — UNION of `lifecycle_events` + mapped `state_transitions` (SUSPEND / UNSUSPEND / TERMINATE / REHIRE / MOVER).

### `1cb6cec` — 2026-07-28 — Attendance IGA revoke actions: No action option

**Why** — Some policies should detect attendance gaps without suspending or disabling anyone.

**What changed:**

- **Admin UI / API** — Revoke action presets include **No action** (empty `actions_json`; pipeline skips execution).

### `2458426` — 2026-07-28 — Attendance IGA policy: missed-punch / consecutive action options

**Why** — Operators need to choose suspend vs disable/deprovision (and optional app revoke) per policy, not only buried rule defaults.

**What changed:**

- **API** — `PUT /config` accepts `punch_rule_actions` (`no_punch_today`, `no_punch_consecutive`); GET config returns current rule actions.
- **Admin UI** — New/Edit policy modal **Revoke actions** dropdowns for missed punch and consecutive absences.

### `81e34a1` — 2026-07-28 — Attendance IGA tab sticky on refresh

**Why** — Sub-tabs always reset to Overview after refresh.

**What changed:**

- **Router** — `attendanceIga` accepts `?tab=`; tab clicks call `syncAppUrl` (e.g. `/?v=attendanceIga&tab=policy`).

### `fa00431` — 2026-07-28 — Attendance IGA Policy tab matches App Access style

**Why** — In-page stepper felt unlike other admin policy UIs (App Access / Adaptive Auth).

**What changed:**

- **Admin UI** — Policy tab is a table (+ New Policy / Edit / Clone / Delete / Feeds); create/edit uses a `modal-wide` form (scope, source, schedule, approval workflow).

### `86fc5a9` — 2026-07-28 — Attendance IGA: Policy create/edit wizard

**Why** — Operators need a guided create/edit flow (scope → source → schedule → approval), not one long form.

**What changed:**

- **Admin UI** — Policy tab is a 4-step wizard (Policy · Source · Schedule · Approval) with Next/Back, review summary, Save, and jump to Configuration for API/SFTP credentials.

### `3d11397` — 2026-07-28 — Attendance IGA: separate Policy vs Configuration tabs

**Why** — Scope/schedule sat next to API/SFTP credentials; operators need a clear Policy tab and a feed Configuration tab.

**What changed:**

- **Admin UI** — top tabs: Overview · Policy · Configuration · …; Policy = name/scope/schedule/actions; Configuration = source + Truein API + SFTP + manual CSV.

### `9ab776d` — 2026-07-28 — Multiple Attendance IGA revoke policies (API/SFTP + dept/type scope)

**Why** — One global Attendance IGA config could not cover Store (SFTP) vs Corporate (Truein API) with different revoke rules and populations.

**What changed:**

- **Migration `052`** — `attendance_iga_config.name`/`slug`/`employee_scope`; `config_id` on rules, exclusions, import_runs; unique keys per config; id AUTO_INCREMENT; existing row becomes Default.
- **Services** — list/create/delete configs; scheduler runs each due enabled policy; evaluation skips employees outside `employee_scope` (departments **and** employment types).
- **API** — `GET/POST /configs`, `DELETE /configs/:id`; `configId` on config/run/rules/exclusions/imports/dashboard; internal run accepts `configId`.
- **Admin UI** — policy picker, clone/new/delete, General scope fields (comma departments + CORPORATE/STORE/PLANT/DC checkboxes).

### `e6eb27b` — 2026-07-27 — Fix access request approve not granting app access

**Why** — Approving marked requests `FULFILLED` but never wrote `app_access_assignments`. mysql2 already parses JSON `item_ids`; `JSON.parse(array)` threw and grants were skipped.

**What changed:**

- **`parseItemIds`** — handle array or string; used on approve + audit.
- **`applyAccessGrants`** — APP_ACCESS / ENTITLEMENT / ROLE; throw if APP_ACCESS has no ids.
- **`POST /api/iga/access-requests/:id/fulfill`** + Admin **Grant access** button to repair stuck FULFILLED requests.

### `2c2cefd` — 2026-07-27 — Enforce idle + absolute session timeouts

**Why** — General Settings “Session” hours were saved but never applied; sessions only used env TTL and never checked inactivity.

**What changed:**

- **`session-policy.ts`** — reads `default_session_hours` (idle) + `session_absolute_hours` (cap); env fallback.
- **Auth** — createSession uses policy TTL; `resolveSession` revokes on idle/absolute and slides `expires_at`; cookie refreshed on `requireAuth`.
- **Portal** — client idle watchdog + 401 → login; Admin Settings labels clarify idle vs absolute.

### `0fb67b6` — 2026-07-27 — Fix user vault migration collation for FK

**Why** — `051` failed on MySQL 8: `emp_id` defaulted to `utf8mb4_0900_ai_ci` while `employees.emp_id` is `utf8mb4_unicode_ci` (`ER_FK_INCOMPATIBLE_COLUMNS`). Migration never applied.

**What changed:**

- **`051_user_credential_vault.sql`** — explicit `utf8mb4_unicode_ci` on table + `emp_id` (safe rewrite; prior apply aborted).

### `1af618a` — 2026-07-27 — Personal Credential Vault for end users

**Why** — PAM Credential Vault is SUPER_ADMIN-only; employees need a place to store personal secrets.

**What changed:**

- **Migration `051`** — `user_vault_entries` (owner-scoped; AES-GCM sealed; types PASSWORD / SSH_KEY / API_TOKEN / NOTE).
- **API** — `/api/me/vault` CRUD + `/reveal`; audit `USER_VAULT_*`; hard isolation from `/api/admin/pam/vault`.
- **Portal** — workspace **Vault** top-nav + My Portal sidebar (`/?v=vault`).

### `6f8ab1a` — 2026-07-27 — App Discovery: portal “Scan from browser” + extension 1.2

**Why** — Users could not find Preview in the extension and got no Discovery results.

**What changed:**

- Extension **1.2.0** — auto-lists domains on popup open; single **Scan & sync** button; content script bridges portal ↔ extension.
- **Discovery UI** — **Scan from browser** when extension is detected; download labeled v1.2.

### `d652768` — 2026-07-27 — App Discovery extension: reliable upload + instant inventory

**Why** — Extension scan produced no inventory: upload relied on fragile tab injection, history query was empty for some Chrome builds, and signals required a separate admin scan.

**What changed:**

- Extension **1.1.0** — history without empty `text`, plus open tabs; direct cookie fetch with tab fallback; clearer status.
- **API** — `POST /api/me/browser-app-signals` with `ingest:true` writes `discovered_apps` immediately (skips catalog matches).

### `ec91a3a` — 2026-07-27 — Add nodemailer dependency for SMTP Email OTP

**Why** — Runtime error: `Cannot find package 'nodemailer'` when SMTP delivery was selected.

**What changed:**

- Added `nodemailer` (+ `@types/nodemailer`) to package dependencies.

### `acef030` — 2026-07-27 — Email OTP notifications: legacy columns + transactional send

**Why** — After UUID fix, send failed with `Field 'recipient' doesn't have a default value` (migration 003 NOT NULL columns).

**What changed:**

- **Migration `050`** — `recipient` / `template` / `payload` nullable with defaults.
- **`sendNotification`** — populates legacy + modern columns.
- **`sendTransactionalEmail`** — MFA OTP delivers once; audit row stores no OTP code.

### `78d43d8` — 2026-07-27 — Fix notifications.id for Email OTP (UUID vs BIGINT)

**Why** — Sending Email OTP failed with `Data truncated for column 'id' at row 1` because `notifications.id` was BIGINT AUTO_INCREMENT while `sendNotification` inserts a UUID.

**What changed:**

- **Migration `049`** — `notifications.id` → `VARCHAR(36)`; channel enum accepts `IN_APP`.

### `d532270` — 2026-07-27 — Show Email/SMS OTP on login when policy allows

**Why** — Enabling Email OTP in MFA policy did not show “Email me a code” at login unless the user had separately enrolled.

**What changed:**

- Login challenge offers `email_otp` / `sms_otp` when allowed by policy and corp email / mobile exists.
- Login OTP verify no longer requires prior enrollment (first success auto-enrolls).

### `81743d6` — 2026-07-25 — TOTP login reliability (SSO / app login)

**Why** — Intermittent MFA failures when signing in directly to an application (SAML resume): restrictive OTP input, clock skew, challenge TTL.

**What changed:**

- TOTP verify: normalize secret/token, ±90s tolerance, period-boundary retry.
- Login MFA UI: text OTP field (no `pattern`/password type), autofocus, strip spaces, use server `redirect`.
- MFA challenge TTL 10 minutes; local login stores `returnTo` for post-MFA app resume.

### `c6dc6d2` — 2026-07-24 — App Discovery extension downloadable in portal

**Why** — Users needed the extension available in the portal, not only as a server folder path.

**What changed:**

- **`GET /extension/app-discovery.zip`** — authenticated zip of the MV3 extension (built on the fly).
- **UI** — Download + install steps on Home, Account → App Discovery, and Admin Discovery.

### `4581184` — 2026-07-23 — App Discovery: browser history extension

**Why** — HTTP disk cache cannot be read by websites or extensions; users need a capable way to find SaaS from the browser.

**What changed:**

- **Extension** — `web/extension/app-discovery` (MV3): scans 90 days of History, reports domains via IdP session tab injection.
- **API** — `/api/me/browser-app-signals` accepts up to 200 domains + `hitCount` / `extension-history`.
- **UI** — Discovery tab install steps for Chrome/Edge Load unpacked.

### `e6e9c72` — 2026-07-23 — App Discovery: browser signals only (no wishlist)

**Why** — Catalog-suggestion list still looked like “discovered apps” the user never used. Browsers also cannot expose HTTP disk cache/history to a website.

**What changed:**

- **Removed** static SaaS wishlist / import-suggestions UX.
- **Migration `048`** — `browser_app_signals` + `BROWSER` source on `discovered_apps`.
- **Portal** — `POST /api/me/browser-app-signals` collects referrer (incl. pre-login), Performance resource hosts, app-launch entity hosts.
- **Scan** — cleans wishlist noise, reconciles catalog matches, ingests aggregated browser signals only.

### `fb15af0` — 2026-07-23 — App Discovery: stop false-positive wishlist dump

**Why** — First MVP scan auto-inserted the entire known-SaaS list as `CATALOG_GAP` and treated registered SAML apps as `SSO_SIGNAL` discoveries.

**What changed:**

- **Scan** — reconciles findings against SAML/catalog → `SANCTIONED`; deletes prior auto `CATALOG_GAP` NEW noise + all `SSO_SIGNAL` rows; returns `suggestions[]` only (not persisted).
- **API** — `POST /api/admin/app-discovery/import-suggestions` for admin-selected import.
- **UI** — scan shows suggestion picker (“Add selected to inventory”); default filter All statuses.

### `8fcae30` — 2026-07-23 — App Discovery MVP (shadow IT inventory)

**Why** — Applications → App Discovery was a stub that looked for non-existent DISCOVERY connectors.

**What changed:**

- **Migration `047`** — `discovered_apps` (domain, source, status, risk, evidence, linked catalog app).
- **Service / API** — list/create/patch/delete, `POST …/scan` (known-SaaS catalog gaps + SAML SSO signals), `POST …/promote` into `applications`.
- **UI** — live App Discovery tab: stats, filters, scan, promote / review / ignore.

### `27ecc88` — 2026-07-23 — Auto-wipe expired access-request approvals

**Why** — Expired JIT requests left PENDING rows in Approvals / My Tasks until someone hit Request Access.

**What changed:**

- 5-minute scheduler + list/decision hooks run global `expireStaleAccessRequests`.
- Pending approvals on expired/closed requests are set to `SKIPPED` (auto-wiped from approver queues).
- Approvals (`scope=tasks`) only lists `ar.status = PENDING`.

### `2f9a219` — 2026-07-23 — Expire stale JIT requests + Request Access status UI

**Why** — A pending APP_ACCESS request hid the app forever; after SLA elapsed users could not re-request. Empty state looked sparse.

**What changed:**

- PENDING requests past `sla_due_at` / `valid_until` (or 3 days if unset) auto-set to `EXPIRED`; approvals skipped; app returns to Request Access.
- Explain API includes `reasonCode`, `slaDueAt`; Request Access shows awaiting-approval / assigned status cards.

### `2c1bf89` — 2026-07-23 — JIT Request Access catalog visibility fixes

**Why** — Users configured a JIT workflow but the app did not appear under Request Access (silent empty catalog).

**What changed:**

- Catalog query simplified (pending-check moved out of brittle `JSON_CONTAINS` SQL).
- Requester-group membership uses collation-safe `group_members` match; clearer denial reasons.
- `GET /api/iga/requestable-applications?explain=1` returns `hidden[]` with per-app reasons; Request Access UI shows them when the catalog is empty.

### `dfff59c` — 2026-07-23 — Fix TOTP invalid after otplib v13

**Why** — Login MFA rejected every authenticator code after the v13 migration (`86d8e31`).

**What changed:**

- otplib v12 enrolled **10-byte** secrets; v13 defaults to `MIN_SECRET_BYTES: 16` and throws `SecretTooShortError` (caught as “invalid code”).
- Verify now uses `createGuardrails({ MIN_SECRET_BYTES: 10 })` for legacy secrets; new enrollments remain 20-byte. Also normalize token/secret and use ±60s clock skew.

### `d74cd8a` — 2026-07-23 — SAML connected-app IGA Request Access (JIT)

**Why** — Operators care about SSO for connected SAML apps, not directory group catalogs. New SAML apps were mirrored as RESTRICTED but Request Access (JIT) stayed off unless manually configured under Access Policy. Assigned users must not be forced through Request Access again.

**What changed:**

- **Service** — `enableSamlAppRequestAccess` / `enableRequestAccessForAllSamlApps` (mirror + default MANAGER→ADMIN workflow + `requestable=1`).
- **API** — auto-enable on SAML create (admin + internal); `POST …/enable-request-access` and `…/enable-request-access-all`; list includes `request_access`.
- **Assigned = no request** — JIT catalog SQL-excludes USER/GROUP/TAG_GROUP grants and pending `APP_ACCESS` requests; submit rejects “already have access”.
- **UI** — SAML Apps: IGA column, Enable Request Access / Enable all; Request Access defaults to Connected applications (SSO); copy clarifies All Applications for assigned apps.

### `4fd270f` — 2026-07-23 — Hide harvested directory groups from Request Access

**Why** — Harvest flooded Request Access with AD/Google groups; those are not app entitlements for end-user request.

**What changed:**

- **Migration `046`** — `entitlements.requestable`; harvested rows set `requestable = 0`.
- **Harvest** — always writes `requestable = 0`.
- **Request Access** — `GET /entitlements` defaults to curated only (excludes connector-harvested groups). Admin catalog uses `?requestable=all`.

### `2cbbed9` — 2026-07-23 — Entitlement harvest from connectors (OIG-style)

**Why** — Oracle IGA pulls app/directory roles into a request catalog via connector harvest; we only had manual entitlements + directory account sync.

**What changed:**

- **Migration `045`** — `ENTITLEMENT_HARVEST` run type, `entitlements.last_harvested_at`, `entitlement_provision_log`.
- **Harvest** — `POST /api/iga/connectors/:id/harvest-entitlements` imports AD/Google groups into `entitlements` (`type=GROUP`, `external_id`, metadata).
- **Fulfillment** — grant / access-request approval adds/removes AD or Google group membership when entitlement is connector-backed.
- **UI** — Directory Sync → **Harvest Roles** on each connector.

### `edff32f` — 2026-07-23 — Birthright rules, Credential Vault, connector provisioning

**Why** — Access Model / PAM areas were Progress or 501 stubs; operators need real birthright matching, a working vault, and reliable connector outbound kicks.

**What changed:**

- **Birthright** — rule evaluator (`dept_ids`, `employment_types`, `roles`, `group_ids`, `exclude_dept_ids`); fixed create/update API (slug + `birthright_rule` JSON); admin UI create/edit/dry-run/run; reconcile revokes grants that no longer match; linked `connector_id` kicks AD/Google sync after grants.
- **Credential Vault** — `/api/admin/pam/vault` CRUD + checkout (AES-256-GCM via `secret-box` / `SESSION_SECRET`); audit `VAULT_*` events; Privileged Access sidebar for SUPER_ADMIN; resources / sessions / system-users CRUD (no session broker).
- **Connectors** — dispatcher accepts `GOOGLE_WORKSPACE` (not only `GOOGLE` / slug).

### `86d8e31` — 2026-07-23 — otplib v13 + Jest 30 + declare node-forge

**Why** — Docker/npm install warned on deprecated `@otplib/*` v12 presets and old `glob` / `inflight` from Jest. After prune, API crashed: `Cannot find package 'node-forge'` (used by SAML auto-key bootstrap but never declared).

**What changed:**

- **Deps** — `otplib@13.4.1` (removed `@otplib/preset-default`); `node-forge` (direct dep for `saml-auto-keys`); `jest@30` + `@types/jest@30` + `ts-jest@29.4`; `overrides.glob = 13.0.6`.
- **MFA** — `src/auth/mfa.ts` uses v13 functional API (`generateSecret` / `generateURI` / `verify` with `epochTolerance: 30` ≈ former `window: 1`).

### `ca22101` — 2026-07-23 — VAPT dependency + hardening patch

**Why** — `npm audit` reported Critical samlify signature-wrapping / XML injection, High axios DoS/prototype-pollution, Moderate nested `uuid`, plus local agent permission file risk and thin security headers.

**What changed:**

- **Deps** — `samlify@2.13.1`, `axios@1.18.1`, `uuid@11.1.1` (+ `overrides.uuid`), `ldapts@9`; `npm audit` → **0 vulnerabilities**.
- **Repo** — ignore `.claude/` (local agent auto-approve must not be committed).
- **Headers** — `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`.
- **RADIUS REST** — rate-limit (120/min/IP) on `/api/internal/radius/*` even with valid internal token.

### `ec41e95` — 2026-07-23 — VPN / RADIUS AAA module

**Why** — VPN gateways (AnyConnect, GlobalProtect, FortiClient, OpenVPN) need IdP-backed AAA with group policies and optional MFA, not only browser SSO.

**What changed:**

- **Migration `044`** — `radius_clients`, `radius_auth_policies`, `vpn_profiles`, `radius_auth_log`.
- **Auth engine** — `src/services/radius-auth.ts` (local/AD password, lifecycle, groups, TOTP append); optional UDP PAP listener (`RADIUS_UDP_ENABLED`).
- **API** — `/api/admin/radius/*` (clients, policies, VPN profiles, logs, test); `/api/internal/radius/authenticate` for FreeRADIUS `rlm_rest`.
- **UI** — Admin → Authentication → **VPN / RADIUS**.
- **Deps** — `radius` (UDP encode/decode). Compose exposes `1812/udp`.

### `0b7b789` — 2026-07-23 — Enterprise Reports Hub

**Why** — Reports was a thin audit/CSV surface; auditors and IAM ops need an executive overview plus governance reports (inventory, MFA, lifecycle, certifications, SoD) in one place.

**What changed:**

- **Admin → Reports → Overview** (`/?v=reportHub`) — KPIs, 30-day auth/SSO trends, request donut, top apps, certification posture, clickable report catalog.
- **Admin → Reports → Identity & Access** (`/?v=govReports`) — tabs: Access inventory · MFA coverage · Lifecycle · Access requests (SLA) · Certifications · SoD · App access changes; filters + CSV export.
- **API** — `/api/admin/reports/{overview,access-inventory,mfa-coverage,lifecycle,access-requests,certifications,sod,app-access-changes}`.
- **SSO adoption** — entitled denominator uses app access assignments (USER + TAG_GROUP) when present; falls back to all ACTIVE users.

### `b235bfa` — 2026-07-23 — Session audit logs in Reports

**Why** — Operators needed a compliance view of portal sessions (who signed in, from where, still active / revoked / expired).

**What changed:**

- **`GET /api/admin/audit/sessions`** — filterable list from `idp_sessions` + CSV export; **`POST …/sessions/:id/revoke`** force-logout.
- **Admin → Reports → Audit & SSO Reports → Sessions** tab (status, issuer, IP, device/geo, duration).

### `37aec33` — 2026-07-23 — Diagnose CF-Connecting-IP ≠ browser public IP

**Why** — `/api/me/client-ip` showed `CF-Connecting-IP=13.203.115.4` while the browser’s public IP was `103.240.236.211`. `remoteAddress` was Cloudflare (`172.69.x`); IdP host EIP was `3.6.124.122`. So Cloudflare’s edge is fine, but the IP Cloudflare saw *connecting to Cloudflare* is a mid-path proxy/host — not the laptop.

**What changed:**

- Richer `/api/me/client-ip` (`diagnosis`, all IP-like headers, Cloudflare-edge detection).
- Skip Cloudflare proxy ranges when choosing client IP; honor optional `X-IdP-Client-IP` / `CLIENT_IP_HEADERS`.

**Ops check:** open `https://idp.lenskart.com/cdn-cgi/trace` — if `ip=` is `13.203.x`, fix the path in front of Cloudflare (old reverse-proxy, SWG, or Transform Rule), not the IdP app.

### `4a66b07` — 2026-07-23 — Fix client IP (use endpoint, not server EIP)

**Why** — IP allowlist deny page showed the IdP/EC2 public IP (`13.203.x`) instead of the user’s endpoint IP when Cloudflare client headers were missing or the origin EIP appeared in `X-Forwarded-For`.

**What changed:**

- **`getClientIp()`** — prefer `CF-Connecting-IP` / `True-Client-IP` / `X-Real-IP`, then public XFF hops; skip private IPs and known server EIP (env + EC2 IMDS warm-up).
- **`GET /api/me/client-ip`** — debug snapshot of resolved IP + headers.
- Deny page warns when CF-Connecting-IP is absent / IP matches origin.

### `ec37d5e` — 2026-07-23 — IP restrict at launch (keep app tiles visible)

**Why** — Applying an IP allowlist hid the app from Home. Desired flow: tile stays visible → launch verifies public IP → allow or show deny page.

**What changed:**

- **`GET /api/apps`** — grant-only listing; exposes `ipRestricted` flag (does not filter by client IP).
- **SSO launch / SP-initiated** — `enforceIp: true`; HTML deny page: “Unrestricted IP — application access denied” (+ public IP).

### `1b7ad50` — 2026-07-23 — Fix user-based app access + IP allowlists

**Why** — User-based Application Access Policy grants returned HTTP 500 (uncaught validation / lookup failures; email > 36 chars rejected poorly). Operators also needed per-app IP restrictions for SSO.

**What changed:**

- **User grants** — resolve targets by `emp_id`, employee number, or corporate email; map create/update errors to 400/404/409; user search in Assign modal.
- **Migration `043`** — `applications.allowed_cidrs` JSON allowlist.
- **SSO / catalog** — `evaluateAppLaunch` enforces IP after grant; `PUT .../applications/:id/ip-policy`; Admin → Application Access Policy → **IP Restrictions** tab.

### `5768b42` — 2026-07-22 — MFA exclude groups override global (incl. enrolled)

**Why** — Putting a group in **Excluded from MFA** skipped new enrollment under global enforce, but users who already had MFA enrolled were still challenged every login — so the exclusion did not effectively override global policy.

**What changed:**

- **`isMfaChallengeRequired`** — excluded-group members skip global/admin MFA and skip enrolled-only challenges; per-user Enforce, group Enforce, and adaptive risk still apply.
- Applied on local password login and Google SSO callback.

### `bf49802` — 2026-07-22 — Admin Access Requests queue + override approve

**Why** — Admins had no console to see pending access requests or to approve/reject when the assigned approver is unavailable.

**What changed:**

- **Admin → Identity Governance → Access Requests** — list pending/all requests; Approve/Reject with admin override.
- **`POST /api/iga/access-requests/:id/decision`** — `adminOverride: true` for ADMIN/SUPER_ADMIN clears remaining approval levels and fulfills (or rejects).
- **`GET /api/iga/access-requests?scope=all`** — optional `status` filter + `pending_approvers`.

### `4e373c7` — 2026-07-22 — JIT Request Access catalog + requester groups

**Why** — Request Access listed every app (including ones already assigned via Access Policy). There was no admin control to mark apps as JIT-requestable or to limit which identity groups may submit requests.

**What changed:**

- **Migration `042`** — `applications.requestable`; `app_group_access_workflows.requester_group_ids`.
- **Admin → Application Access Policy → JIT / Request Workflow** — enable Request Access (JIT), select requester identity groups, approval levels.
- **`GET /api/iga/requestable-applications`** — only JIT apps the user may request; hides already-assigned apps.
- **Submit validation** — rejects non-requestable / ineligible / already-granted apps.

### `1cfb039` — 2026-07-22 — Hide disabled MFA methods from users

**Why** — Unchecking methods under MFA Enforcement Policy still left Email OTP / SMS / Passkey options on the login challenge (hardcoded Google path) and accepted codes for disabled methods.

**What changed:**

- Login challenge UI only shows **enrolled ∩ allowed** methods; Google redirect passes `mfa_methods`.
- `verifyAnyMfaCode` / TOTP enrollment respect `allowed_methods`.
- Settings already filtered by `allowedMethods` — unchanged.

### `4671c4e` — 2026-07-22 — Reuse portal session for SAML SSO (no MFA re-prompt)

**Why** — Users already signed into the IdP portal were challenged for MFA again when launching apps. `/saml/sso` never loaded the session cookie, so SP-initiated SSO always treated them as logged out.

**What changed:**

- **`/saml/sso`** — `resolveSession()` before requiring login.
- **`/saml/launch` / `/saml/resume`** — redirect to login with `returnTo` instead of JSON 401 when unauthenticated.
- **Login page** — if `/api/me` succeeds, continue to `returnTo` (skip password/MFA).
- **§6** — document session reuse for SSO.

### `ecced9e` — 2026-07-22 — Remember MFA on trusted browser

**Why** — After MFA once in a browser, users were challenged again on every password/Google login. Admins expected a policy-controlled skip window (distinct from enrollment grace).

**What changed:**

- **`mfa_policy.remember_device_hours`** (migration `041`, default 24) + Admin MFA Methods UI field.
- **`idp_mfa_trust` cookie** — set after successful MFA / enrollment; bound to empId + User-Agent; skipped on next login unless Adaptive Auth forces MFA/STEP_UP.
- **§5.4** — document remember-device flow.

### `43b41a4` — 2026-07-22 — Edit Application Access Policy assignments

**Why** — Active Assignments only offered Revoke; admins need to change app / type / target without revoke+recreate.

**What changed:**

- **`PUT /api/admin/app-access-policy/assignments/:id`** — update grant fields; conflict if another row owns the same app+type+target.
- **`updateAppAccess()`** in `src/services/app-access-policy.ts` — validate target, audit previous values.
- **Admin UI** — Edit button next to Revoke; modal prefills and saves via PUT.
- **§7 API table** — assignments documented as GET/POST/PUT/DELETE.

### `fc3b8b3` — 2026-07-22 — Fix migration 039 comment split + enforce SAML access policy

**Why** — `039_saml_sp_signing_and_nameid.sql` crashed API startup: migrator compatibility mode split on `;` inside a `--` comment, then executed `NameID = email_corp).…` as SQL. Also ship Access Policy enforcement so SAML SSO requires group/user grants.

**What changed:**

- **`migrations/039_…sql`** — remove `;` from comment (file never successfully applied).
- **`src/db/migrate.ts`** — statement splitter ignores `--` / `/* */` comments.
- **`src/services/app-access-policy.ts`** — SAML slugs always require a policy grant; auto-mirror as `RESTRICTED`; fail closed.
- **`migrations/040_saml_apps_require_access_policy.sql`** — backfill RESTRICTED + `all_active: false`.
- **`admin-saml-apps` / `internal-saml`** — default `all_active: false`; mirror on create.
- **§6.2** — document grant-required SAML launch rules.

**Why** — Users could SSO to SAML apps (SP- or IdP-initiated) whenever they existed in the IdP, even with no group/user assignment. Open path: unmirrored / `PUBLIC` catalog rows plus `entitlement_rule.all_active = true`, and policy errors fell back to birthright.

**What changed:**

- **`src/services/app-access-policy.ts`** — SAML slugs always require a policy grant; auto-mirror as `RESTRICTED`; fail closed on errors.
- **`migrations/040_saml_apps_require_access_policy.sql`** — mirror missing SPs, force `RESTRICTED`, set `all_active: false`.
- **`admin-saml-apps` / `internal-saml`** — default `all_active: false`; mirror on create.
- **§6.2** — document grant-required SAML launch rules.

### `1f1c78f` — 2026-07-22 — SAML signing options + admin attribute mapping

**Why** — Operators needed per-app control of signed Assertion/Response and IdP→SP attribute maps (NameID source + AttributeStatement) without SQL/internal API.

**What changed:**

- **`migrations/039_saml_sp_signing_and_nameid.sql`** — `sign_assertions`, `sign_response`, `nameid_attribute`, `merge_default_attrs`.
- **`src/saml/types.ts` / `sp-registry.ts` / `idp.ts`** — richer employee context; per-SP signing; NameID from mapped field; explicit Response `signatureConfig`.
- **`src/api/admin-saml-apps.ts`** — create/update/list expose maps + signing; `GET …/attribute-fields`.
- **`web/js/views-admin.js`** — attribute-map editor + signing toggles on SAML register/edit modals.
- **§6.1 / §6.2** — document signing and mapping.

### `e833a8d` — 2026-07-22 — Fix SAML InResponseTo double-escaping (SentinelOne XSD)

**Why** — SentinelOne SSO Test failed with `Invalid SAML Response. Not match the saml-schema-protocol-2.0.xsd`. Root cause: template tag replacement treated the closing quote of `Destination="…"` as the opener for adjacent `{InResponseToAttr}`, emitting `InResponseTo="&quot;request-id&quot;"`.

**What changed:**

- **`src/saml/idp.ts`** — replace `="{Tag}"` / bare `{Tag}` correctly; keep `InResponseToAttr` and statement blocks as raw XML; simplify AttributeValue (drop `xsi:type`).
- **§6.1** — document the tag-replacement rule.

### `1ac0837` — 2026-07-22 — Harden SAML Response for SentinelOne XSD validation

**Why** — SentinelOne still returned `Not match the saml-schema-protocol-2.0.xsd` after the prior AttributeStatement fix.

**What changed:**

- **`src/saml/idp.ts`** — separate AttributeStatement/AuthnStatement tags; Okta-style attribute XML; sign Assertion + Response; use registry ACS/entity ID; NCName-safe InResponseTo; strip empty AttributeStatement; emit build diagnostics in logs.

### `2cb7d8d` — 2026-07-22 — SAML AttributeStatement schema + SentinelOne auto-provision attrs

**Why** — SentinelOne rejected responses with `Invalid SAML Response. Not match the saml-schema-protocol-2.0.xsd` (empty AttributeStatement). Auto-provisioning also needs Mail + Display name attributes.

**What changed:**

- **`src/saml/idp.ts`** — never bake/emit empty AttributeStatement; simplify AttributeValue; always release mail/email/displayName; safer tag replacement + timestamps.
- **`src/saml/types.ts`** — default map includes `mail`.
- **§6.1** — document AttributeStatement / auto-provision rules.

### `2a4c8a6` — 2026-07-22 — Omit InResponseTo on IdP-initiated SAML

**Why** — Portal tile launch (IdP-initiated) failed at SentinelOne while SP-initiated SSO worked. Unsolicited responses were sent with `InResponseTo=""`, which WebSSO SPs reject.

**What changed:**

- **`src/saml/idp.ts`** — emit `InResponseTo` only when responding to an AuthnRequest; omit the attribute for IdP-initiated launches.
- **§6.1** — document unsolicited-response rule.

### `2ed0d8c` — 2026-07-22 — Fix SamlLib ESM crash on AuthnStatement template

**Why** — Deploy failed: `Cannot read properties of undefined (reading 'defaultLoginResponseTemplate')` because `import * as saml` does not expose `SamlLib` under Node ESM interop in Docker.

**What changed:**

- **`src/saml/idp.ts`** — hardcode login-response template XML; local `replaceTagsByValue` (no module-load `saml.SamlLib` access).

### `7ab7b5b` — 2026-07-22 — SAML AuthnStatement for WebSSO SPs (SentinelOne)

**Why** — SentinelOne SSO Test failed with `The Assertion must include an AuthnStatement element`. samlify's default IdP response omits `AuthnStatement`.

**What changed:**

- **`src/saml/idp.ts`** — set `loginResponseTemplate` and `customTagReplacement` so SP- and IdP-initiated assertions include `AuthnStatement` + mapped `AttributeStatement`.
- **§6.1** — document assertion shape.

### `0e77701` — 2026-07-21 — OAuth / OIDC app integration visibility

**Why** — OIDC client registry lived under Applications but the API required the `authentication` module; the tab was labeled only “OIDC”, so OAuth app integration was easy to miss next to SAML.

**What changed:**

- **`src/api/config-oidc-clients.ts`** — allow `applications` or `authentication` portal modules.
- **Dashboard** — OIDC / OAuth apps KPI (active + registered) deep-links to Applications → OIDC / OAuth.
- **Applications UI** — tab renamed **OIDC / OAuth**; Pre-built Integrations gain All / SAML / OIDC·OAuth protocol filters; Custom OAuth / OIDC app card clarified.
- Asset cache `oauth1`.

### `f2710d8` — 2026-07-21 — Google group sync auto-discovery (blank Sync Groups)

**Why** — Google inbound user sync succeeded but Identity → Groups stayed empty. Unlike AD, blank `syncGroups` skipped group mirroring entirely, and the JWT omitted `admin.directory.group.readonly` unless Sync Groups was filled in.

**What changed:**

- **`src/services/group-sync.ts`** — blank / `*` / `ALL` Sync Groups lists Workspace groups via Admin SDK (`customer=my_customer`, cap 200) and mirrors members into IdP groups.
- **`src/services/google-directory-config.ts`** — always request user + group.readonly scopes; `*`/blank is not a user-import filter; membership mirroring defaults on.
- **`src/services/google-sync.ts`** — inbound runs always attempt group sync and report `(auto-all)` in the run summary.
- **`web/js/views-stubs.js`**, **`web/index.html`** — Sync Scope / Groups hints + asset `ggrp1`.

### TBD — 2026-07-21 — Audit & compliance reports (filters, export, evidence)

**Why** — Audit & SSO Reports lacked date filters, search, pagination, CSV export, and usable compliance evidence generation.

**What changed:**

- **API** — `/api/admin/audit/{saml,system,auth-attempts}` support `from`/`to`, filters, `offset`, `export=csv`; `/integrity` + `/summary`; SSO reports accept date window; `POST /api/iga/reports` builds evidence payload + JSON download.
- **UI** — Audit page: filter bar (7/30/90d), Export CSV, pagination, Auth attempts tab, payload viewer, hash-chain verify; SSO analytics date window + enterprise panels; Compliance Reports generate modal + period display fix.

### `529cd47` — 2026-07-21 — Fix Google portal OAuth redirect + clearer errors

**Why** — Directory sync (service account) can succeed while portal “Continue with Google” fails. Token exchange often failed when authorize/callback `redirect_uri` diverged, or DB Client ID was paired with a stale secret. Errors looked like “credentials are correct”.

**What changed:**

- Canonical redirect URI from `PUBLIC_BASE_URL`; same URI stored in OAuth `state` for token exchange.
- Login shows Google error detail (`invalid_client`, `invalid_grant`, …).
- Portal sign-in tab clarifies Web client vs sync SA; shows redirect URI + credential source; ADMIN may save OIDC settings.
- Case-insensitive employee email match after Google login.
- Asset cache `ud10`.

### `5b11c4a` — 2026-07-21 — Universal Directory users: real totals + pagination

**Why** — Users tab requested `limit=200` and showed `users.length` as KPIs, so a ~7700 Google directory looked like only 200 users.

**What changed:**

- **API** — `GET /api/admin/users` returns `stats.withAd` / `withGoogle` / `localOnly` for the full filtered set; max `limit` raised to 1000.
- **UI** — paginated list (100/page) with “Showing X–Y of Z”; KPIs use API `total` + `stats`.
- Asset cache `ud9`.

### `853bf0c` — 2026-07-21 — Harden Google portal sign-in against MFA/OIDC failures

**Why** — `/auth/google/callback` returned generic `auth_failed` when MFA method tables were missing/unavailable, and clearing Google connector Workspace domains could remove the only hosted-domain source for OIDC.

**What changed:**

- **MFA** — enrollment / WebAuthn / policy lookups catch missing-table errors so Google login precheck does not throw.
- **Google callback** — maps OAuth token errors (`invalid_client`, `invalid_grant`, …) to `google_oauth_error`; MFA gate includes `groupEnforce`.
- **Connector save** — empty `customerDomain` no longer deleted on merge; Portal sign-in save requires Workspace domains.

### `e532d06` — 2026-07-21 — Connector Sync Scope clears persist on save

**Why** — Clearing Sync OUs / Groups / Users and saving reloaded the old values: the UI omitted empty fields, so `PUT /connectors/:id` merge kept prior `config_json` keys.

**What changed:**

- **UI** — `collectFormData` sends `''` for cleared non-secret fields (secrets still omit blank to keep stored value).
- **API** — empty/`null` config values delete the key on merge.
- Asset cache `ud5`.

### `f970de8` — 2026-07-21 — Fix Google Full Sync 500 (`FULL` vs `FULL_SYNC`)

**Why** — `POST /api/admin/directory/google/full-sync` returned 500 while incremental sync succeeded. `connector_runs.run_type` ENUM allows `FULL_SYNC`, but the code inserted `FULL`.

**What changed:**

- **`src/services/google-sync.ts`** — `runGoogleFullSync` / inbound disable-deleted path use `FULL_SYNC`.

### `f970de8` — 2026-07-21 — Group members CSV upload (add + remove)

**Why** — Operators need to add/remove many local-group members from a spreadsheet, not only paste text.

**What changed:**

- **API** — `POST /api/admin/groups/:id/members/bulk` accepts `csvText` and `action: add|remove`; `GET /api/admin/groups/members/csv-template`.
- **UI** — Manage Members modal: download template + Choose CSV for add and remove (local groups only).
- Asset cache `ud4`.

### `e6bfa28` — 2026-07-21 — Consistent Employee ID + bulk local group members

**Why** — UI showed directory `emp_id` (e.g. `LOC58DC3A00`) in Groups / Users while Universal Directory showed HR `employee_number` (e.g. `116970`). Local groups also needed paste-based bulk add.

**What changed:**

- **Display** — Groups members modal, admin Users list, and profile header prefer `employee_number`, with directory `emp_id` as secondary when different.
- **API** — group member add/remove resolve by email / `employee_number` / `emp_id`; new `POST /api/admin/groups/:id/members/bulk` (max 500).
- **UI** — local group Manage Members modal gains bulk-add textarea; asset cache `ud3`.

### `e9fb5e4` — 2026-07-21 — Directory profile view + manual edit + Google attr sync

**Why** — Profile drawer failed to open (`openProfilePanel` vs `openProfileDrawer`); Google dept/employee ID often empty; operators need manual edit when sync does not fill fields.

**What changed:**

- **UI** — fixed profile drawer open; Overview **Edit profile** modal; show Employee ID vs Directory ID separately.
- **API** — `PUT /api/admin/users/:empId/profile` (manual attrs, `sync_status=MANUAL`).
- **Google extract** — richer employeeId/externalIds/customSchemas; department falls back to OU leaf; title/costCenter/location scan all orgs.

### `e9fb5e4` — 2026-07-21 — MFA Policies tab: group-wise allowed methods

**Why** — Operators need to assign MFA methods per directory group (e.g. store staff TOTP-only), not only org-wide.

**What changed:**

- **Migration `038_mfa_group_policies.sql`** — `mfa_group_policies` (group_id, allowed_methods, enforce, active).
- **Resolver** — `getAllowedMfaMethods(empId)` intersects global ceiling with union of the user’s group policies; `enforce` requires MFA at login.
- **API** — `GET/POST/PUT/DELETE /api/admin/users/mfa-group-policies` (registered before `/:empId`).
- **UI** — Strong Auth Methods gains **MFA Policies** tab (create/edit/delete per group).

### `977256f` — 2026-07-21 — Fix MFA policy GET shadowed by `/:empId`

**Why** — Saving excluded groups appeared to work, then the shuttle reset: `GET /api/admin/users/mfa-policy` was matched as `GET /:empId` (`empId=mfa-policy`) → 404 → UI treated policy as empty.

**What changed:**

- **`src/api/admin-users.ts`** — register `/mfa-policy`, `/mfa-delivery-status`, and `/mfa-delivery` **before** `/:empId`.

### `07895eb` — 2026-07-21 — Email OTP: HTTP API transport + Admin GUI

**Why** — Operators need API-based email (SendGrid-style gateway) in addition to classic SMTP.

**What changed:**

- **Migration `036_email_api_delivery.sql`** — `email_transport`, `email_api_url`, `email_api_key` on `general_settings`.
- **Dispatch** — `notification.ts` posts `{ to, subject, body, from }` when transport is `api`.
- **UI** — Email OTP form offers SMTP vs HTTP API pills; status shows Ready · SMTP / Ready · API.

### `07895eb` — 2026-07-21 — MFA OTP delivery configurable from Admin GUI

**Why** — Operators need to configure Email/SMS OTP delivery from the portal (enterprise forms), not by editing `.env`.

**What changed:**

- **Migration `035_mfa_delivery_settings.sql`** — SMTP + SMS columns on `general_settings`.
- **Resolver** — `src/services/mfa-delivery-config.ts` (DB overrides env); used by `notification.ts` and `mfa-otp.ts`.
- **API** — `GET /mfa-delivery-status` (masked) + `PUT /mfa-delivery` (save/clear).
- **UI** — MFA Methods “OTP delivery channels” enterprise panel (SMTP + SMS forms, status badges, clear actions).
- **Docs** — env vars documented as optional fallbacks.

### `07895eb` — 2026-07-21 — MFA: Email OTP, SMS OTP, WebAuthn

**Why** — Admin MFA Methods listed WebAuthn, Email OTP, and SMS OTP as planned only; operators need enrollment, login verification, and policy toggles.

**What changed:**

- **Migration `034_mfa_extended_methods.sql`** — `mfa_method_enrollments`; default `allowed_methods` includes all five method keys.
- **Backend** — `mfa-otp.ts`, `mfa-webauthn.ts`, `mfa-methods.ts`; `@simplewebauthn/server`; unified `verifyAnyMfaCode`.
- **API** — `/api/me/mfa/email|sms|webauthn/*`; login `mfa-send-otp`, `mfa-webauthn/*`.
- **UI** — Admin MFA Methods live badges + policy checkboxes; Settings MFA grid; login step supports OTP + passkey.
- **Env** — optional `SMS_API_URL`, `MFA_OTP_DEV_LOG`, `WEBAUTHN_RP_ID`.

### `07895eb` — 2026-07-21 — Connector status = Connected only after test

**Why** — Directory sources showed ACTIVE immediately on save even when never tested/synced.

**What changed:**

- New connectors start as **CONFIGURED**; **CONNECTED** only after a successful Test Connection (or health check).
- Failed tests set **ERROR**; periodic health scheduler re-checks every 15 minutes.
- Sync requires CONNECTED (legacy ACTIVE still allowed). Migration `037_connector_health.sql` backfills never-synced ACTIVE → CONFIGURED.

### `07895eb` — 2026-07-21 — Universal Directory enterprise users module

**Why** — Google-synced users lacked department/employee ID and other org attrs; Operators needed bulk import, richer local user create, attribute mapping, sync controls, and bulk actions in one place.

**What changed:**

- **Migration 033** — `employees` extended attrs (`employee_number`, `first_name`/`last_name`, `username`, `mobile`, `cost_center`, `location`, `office_address`, `photo_url`, `attrs_synced_at`, `sync_status`); `directory_attr_maps`, `directory_sync_settings`, `directory_user_audit`.
- **Google sync** — maps Admin SDK org/phone/manager/photo fields onto existing + new users; Sync Settings toggles; Full Sync + Sync Now APIs; audit trail.
- **Bulk import** — mandatory HR fields, validate/preview/report, template download; UI Bulk Upload on Users tab.
- **Local user** — expanded create form (IDs, contact, org, password generate, welcome, groups).
- **Users UI** — filters, checkboxes + bulk actions, profile fields (sync status/time), Attribute Mapping + Sync Settings tabs.

### 363f782 — 2026-07-21 — OIDC Client Registry + OAuth / OIDC Issuer (OP)

**Why** — Phase 3 AM: apps need this IdP to issue OIDC tokens (not only SAML). Client registry UI existed; issuer routes did not.

**What changed:**

- **OP** — `src/oidc/*`: discovery, JWKS, `/oauth/authorize` (+ login resume), `/oauth/token` (code + refresh, PKCE), `/oauth/userinfo`; RS256 JWT access + ID tokens via `jose`.
- **Keys** — reuse SAML IdP RSA key when configured; else auto-generate + persist under `OIDC_KEY_DIR`.
- **Registry** — hardened `/api/admin/oidc-clients` (zod validation, GET by id, edit redirects/scopes/grants); UI edit modal + live endpoint banner.
- **Docs / roadmap** — §6.4a + Phase 3 item marked live.

### 6a35471 — 2026-07-19 — VAPT hardening (portal RBAC, MFA, SSRF, XSS)

**Why** — Security review found portal module permissions were UI-only (scoped operators had full Admin API power), plus session/MFA/XSS/SSRF gaps.

**What changed:**

- **RBAC** — `requirePortalModule(...)` on all `/api/admin/*` and IGA admin routes; Super Admin–only for Google OIDC PUT, portal SSL mutate, and minting `SUPER_ADMIN` local accounts.
- **Sessions** — Redis session hit re-validates DB revocation + refreshes role; HMAC cookie verify is length-safe (no `timingSafeEqual` throw).
- **MFA** — Google OIDC runs the same MFA/adaptive gate as local login; `enforce_for_admins` (default off) covers portal operator roles when enabled in Strong Auth policy; operators use the same grace/defer path as other users; MFA disable/regen requires step-up.
- **Password policy** — default policy enforced on self-service change, admin create, and admin reset.
- **SSRF** — outbound URL allowlist/denylist for Attendance IGA, workflow webhooks, event triggers.
- **XSS** — `esc()` escapes `'`; JSON-in-`data-*` uses `escAttrJson`.
- **Diagnostics** — `/diagz` and `/metrics` require `X-Internal-Token`; internal token compares are timing-safe.
- **IDOR** — employee state-history applies management scope.
- **SAML** — AuthnRequest Issuer extraction strips XML comments and prefers Issuer inside `<AuthnRequest>`.

### TBD — 2026-07-19 — SSO Configuration UI polish

**Why** — Authentication / SSO Configuration page looked flat and misaligned (cramped 3-column grid, inconsistent label/value rows, form mixed into read-only panel).

**What changed:**

- **Layout** — SSO page uses `ent-panel` stacks: SAML + local login in a balanced 2-column row; OIDC status and Google settings form in a split panel.
- **Design system** — upgraded `.kv-list` / `.kv` (bordered rows, uppercase labels, aligned values), pill badges with status dots, structured `.card-head` / `.card-body`, theme-aware content background.
- **Assets** — cache bust `2026-07-19-ui-pro1`.

### TBD — 2026-07-19 — Portal themes: Midnight + Sand

**Why** — Users requested additional appearance options beyond the original five themes.

**What changed:**

- **Themes** — added **Midnight** (deep indigo dark) and **Sand** (warm cream light) with full token palettes in `web/css/styles.css`.
- **Picker** — `web/js/theme.js` registers seven themes; swatch previews and `theme-color` meta updated.
- **Boot** — `web/index.html` inline theme guard accepts `midnight` and `sand`; asset cache bust `2026-07-19-theme2`.

### TBD — 2026-07-19 — Portal module roles (no PAM) + custom R/W

**Why** — Need clear console roles without PAM (not designed yet), plus Application Contributor, User & Group Manager, and custom roles with per-module Read/Write.

**What changed:**

- **Migration `032_portal_module_roles.sql`** — `portal_roles` + `portal_role_permissions`; expands `local_accounts.role`; seeds Super Admin, Admin, Application Contributor, User and Group Manager.
- **No PAM role** — Privileged Access hidden from sidebar; `/api/admin/pam/*` returns `501 PAM_NOT_AVAILABLE`.
- **Custom roles** — Super Admin creates roles under Administrators with module Read/Write matrix.
- **Session** — `/api/me` returns `portalModules` + `portalRoleName`; sidebar/routes gated by module.
- **API** — `/api/admin/portal-roles` CRUD; `requirePortalModule` middleware.

### TBD — 2026-07-19 — UI layout QC (License vertical text + shared grids)

**Why** — License Edition Details rendered values as vertical single-character columns; same nested-`.kv` / `grid-column:span` pattern risked Branding, Health, Dashboard, and Tickets. Local Docker was also serving a baked image, so host `web/` edits never appeared until remount/rebuild.

**What changed:**

- **Root cause** — nested `.kv` inside `.kv` packed rows into the 160px label track + `word-break:break-all` → character-per-line wrap.
- **License** — Edition Details uses a real `<table class="lic-table">` (not `.kv` / `.ent-kv`).
- **CSS** — hardened `.kv` / `.ent-kv`; new `.grid-main-side` / `.lic-layout`.
- **Pages** — Branding, System Health, Dashboard system status, Tickets detail, SSO Reports cards.
- **Local Docker** — `docker-compose.local.yml` mounts `./web:/app/web:ro` so UI edits show on `:8081` without image rebuild.
- **Assets** — cache bust `2026-07-19-lic-fix1`.

### TBD — 2026-07-18 — Duplicate surface merger (nav + tabs)

**Why** — Several admin pages duplicated the same capability under separate sidebar entries (triggers vs workflows, discovery vs applications, SSO reports vs audit, tag groups vs groups).

**What changed:**

- **Workflows** — Event Triggers merged as a tab under Workflows; old `eventTriggers` redirects to `workflowLibrary?tab=triggers`.
- **Applications** — App Discovery merged as a tab; old `appDiscovery` redirects to `applications?tab=discovery`.
- **Audit & SSO Reports** — SSO Reports merged as a tab; old `ssoReports` redirects to `audit?tab=sso`.
- **Groups** — Tag Groups CRUD under `/?v=groups&tab=tags` (same APIs as Application Access Policy).
- **Attendance** — when Attendance IGA is enabled, legacy `POST /api/internal/ingest/truein` skips unless `force:true` (pairs with existing risk-scan skip).
- **Assets** — cache bust `2026-07-18-dup-merge1`.

### TBD — 2026-07-18 — Enterprise UI polish (console-wide design system)

**Why** — Admin and end-user pages looked uneven next to Attendance IGA; the console needed a single professional craft level.

**What changed:**

- **Typography** — IBM Plex Sans + IBM Plex Mono; tighter type scale and letter-spacing.
- **Tokens** — cooler slate palette, smaller radii, quieter shadows, focus rings.
- **Shell** — denser topnav/sidebar; content atmosphere + page-enter motion; refined tables, badges, modals, buttons, forms, empty states.
- **Shared primitives** — `.ent-*` panel/toolbar/status classes; AIG styles remain; unified `header()` / `statCard()` markup.
- **Surfaces** — login hero, License matrix, General Settings stack, end-user portal headers.

### `eb6eec8` — 2026-07-18 — Full-codebase QC pass (security, CRUD, roles, dual pipelines)

**Why** — Cross-module audit found secret leaks, many UI↔API field mismatches, ADMIN nav hitting SUPER_ADMIN-only APIs, and dual attendance paths that could double-suspend.

**What changed:**

- **Security** — redact `google_oidc_client_secret` from general-settings GET; redact Attendance IGA tokens/SFTP secrets on config GET; never echo event-trigger webhook secrets.
- **Access requests** — accept `APP`→`APP_ACCESS`, default `targetEmpId` to requester; `GET /api/iga/roles` + open entitlements list for end-user catalog.
- **Tickets / Password policies / SoD / Notifications / PAM / System users / Business roles** — UI payloads and displays aligned to DB/API; SoD PUT is partial (toggle no longer wipes policy).
- **Role walls** — SAML apps, OIDC clients, adaptive auth, password policies, portal SSL, connectors write, SoD CRUD, birthright run, notification test/dispatch opened to `ADMIN` + `SUPER_ADMIN` (matches sidebar).
- **Attendance ownership** — when Attendance IGA `enabled=1`, `POST /api/internal/risk-scan` skips (no double-suspend); legacy Truein ingest returns a warning if IGA is on.
- **Nav / labels** — Login Customization → Branding; Connectors → Directory Sync; License/MFA/Workflow copy honesty; dual `022_*` migrations left as-is (tracked by full filename).
- **Intentional dual registries** — `saml_service_providers` remains SAML runtime; `applications` is IGA catalog (slug mirror via `syncSamlAppsToCatalog`). Three workflow surfaces remain layered (library / triggers / app-access approvals) with clearer UI labels.

### `eb6eec8` — 2026-07-18 — Attendance IGA: Truein API integration + empty-import safety guard

**Why** — Lenskart uses Truein for attendance; integration requires Bearer token auth and date-based daily API fetch without suspending users when HR data is missing.

**What changed:**

- **`migrations/031_attendance_iga_truein.sql`** — `api_provider` (`GENERIC`|`TRUIN`), `api_config` JSON.
- **`src/services/attendance-iga/truein-client.ts`** — Truein fetch with token, date params, lookback, default field mapping.
- **`GET /api/admin/attendance-iga/api/preview`**, **`POST .../api/test`** — preview request and test connection.
- **Pipeline guard** — skips rule evaluation when import yields zero valid records (REST/SFTP/file).
- **Admin UI** — Truein configuration panel, test connection, setup guide.

### `eb6eec8` — 2026-07-18 — Attendance IGA: dynamic SFTP date templates + enterprise UI

**Why** — HR uploads a new dated CSV daily (e.g. `attendance_2026-07-18.csv`); admins need path preview and a polished governance console.

**What changed:**

- **`src/services/attendance-iga/date-template.ts`** — expands `{YYYY-MM-DD}`, `{YYYYMMDD}`, `{date}`, etc.; lookback if today's file missing.
- **Updated** `sftp-fetcher.ts`, SFTP config schema (`fileNameTemplate`, `timezone`, `dateOffsetDays`, `lookbackDays`).
- **`GET /api/admin/attendance-iga/sftp/preview`** — resolved path candidates.
- **Updated** Attendance IGA admin UI (status bar, panel layout, live path preview, styled tables).

### `eb6eec8` — 2026-07-18 — Attendance IGA: SFTP auto-fetch for CSV imports

**Why** — HR attendance files are often dropped on SFTP; the scheduler should pull them automatically without manual upload.

**What changed:**

- **`migrations/030_attendance_iga_sftp.sql`** — `sftp_config` JSON + `sftp_last_file`; `source_type` adds `SFTP`; `BOTH` now means REST API + SFTP on schedule.
- **`src/services/attendance-iga/sftp-fetcher.ts`** — SFTP connect with password or key, fetch exact path or newest file in directory, exponential backoff, optional archive/delete.
- **Updated** orchestrator, scheduler, admin API, Attendance IGA config UI (`Run SFTP Import` button).
- **Dependency:** `ssh2-sftp-client` (native `ssh2` module; Docker builder installs `python3 make g++`).

### `eb6eec8` — 2026-07-18 — Attendance-Based Identity Governance (import, rules, approvals, rollback)

**Why** — HR attendance gaps should automatically suspend or remove application access under configurable business rules, with full audit and reversible rollback.

**What changed:**

- **`migrations/029_attendance_iga.sql`** — config singleton, rules A–H, exclusions, staging, import runs, evaluations, approvals, executions, rollback log.
- **`src/services/attendance-iga/`** — `fetcher` (REST + CSV), `orchestrator` (import → match → rules → approval/execute), `actions` (SSO mutations + rollback snapshots + notifications), `scheduler` (5m/15m/1h/1d polling; skips user actions when API fetch fails after retries).
- **`src/api/config-attendance-iga.ts`** — admin API at `/api/admin/attendance-iga/*`.
- **`src/api/internal.ts`** — `POST /api/internal/attendance-iga/run` for automation hooks.
- **`src/index.ts`** — mounts router; starts `startAttendanceIgaScheduler()` on boot.
- **`web/js/`** — `api.js` client, `app.js` route, `views-stubs.js` admin UI (dashboard, config, imports, approvals, executions).

### TBD — 2026-07-16 — Workflow engine: definitions, event triggers, execution + run history

**Why** — Workflow Library and Event Triggers admin pages existed but workflows were never executed; frontend sent field names the API did not accept.

**What changed:**

- **`migrations/028_workflow_runs.sql`** — `workflow_runs` table for execution history.
- **`src/services/workflow-engine.ts`** — runs active `workflow_definitions` on platform events; step types: `NOTIFY`, `GRANT_BIRTHRIGHT`, `REVOKE_BIRTHRIGHT`, `WEBHOOK`.
- **`src/services/event-dispatcher.ts`** — `emitPlatformEvent()` fires `event_triggers` then starts matching workflows (fire-and-forget).
- **`src/api/config-workflows.ts`** — zod validation; accepts UI `steps` / `channel` / `target_url`; `GET /runs` endpoint.
- **Hooks** — FSM (`employee-state-machine.ts`), lifecycle (`user-lifecycle.ts`), access requests (`access-request-workflow.ts`).
- **`web/js/views-stubs.js`** — Workflow Library step builder + run history tab (replaces raw JSON textarea).

### TBD — 2026-06-08 — Google sync: scoped user lookup and outbound limits

**Why** — Sync with explicit Sync Users (e.g. `bipin.rai@lenskart.com`) reported 0 inbound users while outbound failed on 24 unrelated IdP employees (BIDIRECTIONAL tried to provision everyone).

**What changed:**

- **Fixed:** `src/services/google-directory-config.ts` — explicit Sync Users are fetched via `users.get` by email; reports not-found addresses; outbound skips employees outside scope (unless they already have a Google identity link).
- **Updated:** `src/services/google-sync.ts`, `src/api/iga.ts` — consume scoped user result; sync history shows not-found emails.
- **Updated:** `web/js/views-stubs.js` — Sync Users field hint (save before sync).

### TBD — 2026-06-08 — Google sync: fix outbound SQL column names

**Why** — Google Workspace connector sync failed after inbound user import with `Unknown column 'department' in 'field list'` because outbound reconcile queried non-existent `department` / `title` columns on `employees` (schema uses `dept_id` / `role`).

**What changed:**

- **Fixed:** `src/services/google-sync.ts` — outbound phase selects only existing columns (`emp_id`, `full_name`, `email_corp`, `ilg_state`).
- **Fixed:** `src/api/config-birthright.ts` — dry-run and run endpoints use `dept_id` instead of `department`.

### TBD — 2026-06-07 — Bulk user import (create/update + group assignment)

**Why** — Admins needed a single console workflow to create or update large user populations (up to 100,000 rows) and assign local group membership without one-by-one UI clicks.

**What changed:**

- **New:** `src/services/bulk-user-import.ts` — batch upsert employees by email with optional group membership (`INSERT IGNORE` into `group_members` for local groups only).
- **New:** `src/api/admin-bulk-users.ts` — `POST /api/admin/bulk-users/batch` (max 500 rows per request; `upsert` / `create` / `update` modes).
- **Updated:** `src/index.ts` — mounts `/api/admin/bulk-users`.
- **Updated:** `web/js/views-stubs.js` — **Bulk User Import** admin page: CSV upload/paste, chunked progress bar, error export.
- **Updated:** `web/js/app.js` — Identity sidebar route `bulkUsers`.
- **Updated:** `web/js/api.js` — `bulkUsersBatch()` client.
- **Updated:** `web/index.html` — asset cache version bump for deploy.

### TBD — 2026-06-07 — OIDC client delete removes registration from list

**Why** — Delete on the OIDC / OAuth Applications page only set `active = 0`, so clients stayed visible with status **Off** and appeared undeletable.

**What changed:**

- **Updated:** `src/api/config-oidc-clients.ts` — `DELETE /api/admin/oidc-clients/:id` now hard-deletes the client (and related `oauth_tokens` rows), matching SAML app delete behavior.

### TBD — 2026-06-07 — Defer MFA enrollment to next sign-in

**Why** — Users forced into login-time MFA setup had no way to exit the flow; they needed a clear path to complete setup on a later sign-in (with optional grace-period access).

**What changed:**

- **Updated:** `src/auth/local-auth.ts` — `POST /auth/local/login/mfa-enroll/defer` clears the enroll challenge; during `grace_period_hours` (Redis-tracked from first required login) issues a session, otherwise returns `{ deferred, session:false }`.
- **Updated:** `web/js/views-end-user.js` — enrollment step shows **Set up on next sign-in** (or **Continue without MFA for now** during grace).
- **Updated:** `web/js/api.js` — client helper for defer endpoint.

### TBD — 2026-06-07 — Login-time MFA enrollment for enforced users

**Why** — Users with MFA enforced by policy saw a dead-end error on the password step instead of being guided to enroll TOTP before sign-in.

**What changed:**

- **Updated:** `src/auth/local-auth.ts` — password OK + MFA required but not enrolled now returns `{enrollRequired, enrollChallengeId}` instead of HTTP 403; added Redis-backed `POST /auth/local/login/mfa-enroll` and `POST /auth/local/login/mfa-enroll/confirm` (no session cookie required until confirm succeeds).
- **Updated:** `web/js/views-end-user.js` — login flow renders inline QR enrollment step after password verification.
- **Updated:** `web/js/api.js` — client helpers for login-time MFA enrollment endpoints.

### TBD — 2026-06-07 — Avoid false adaptive blocks before MFA enrollment

**Why** — First-time users were sometimes blocked with `ADAPTIVE_BLOCKED` before they could enroll MFA because ip-api `hosting` networks were treated as TOR/proxy signals.

**What changed:**

- **Updated:** `src/services/adaptive-auth-engine.ts` now treats only ip-api `proxy` as TOR/proxy blocking signal (`TOR_PROXY` / `NETWORK_TYPE=TOR`).
- **Updated:** `src/services/adaptive-auth-engine.ts` now treats ip-api `hosting` as a lower-weight risk signal (`hosting_network`, +10) instead of immediate proxy-block behavior.
- **Outcome:** first-time enforced users can reach MFA enrollment-required flow in normal enterprise egress/NAT environments while retaining block behavior for anonymizing proxy traffic.

### TBD — 2026-06-07 — Exclude groups from MFA policy

**Why** — Security/ops teams needed a safe exception path to exempt selected groups from global/admin MFA enforcement without disabling adaptive MFA controls.

**What changed:**

- **Updated:** `web/js/views-stubs.js` — MFA policy UI now includes **Exclude Groups from Policy MFA** with group search and multi-select.
- **Updated:** `src/api/admin-users.ts` — `POST /api/admin/users/mfa-policy` now accepts `excluded_group_ids`.
- **Updated:** `src/auth/local-auth.ts` — login reads excluded groups from `mfa_policy`, checks `group_members`, and skips global/admin policy MFA for matched users (while still enforcing adaptive and per-user MFA policies).

### TBD — 2026-06-07 — MFA reset now forces re-enrollment consistently

**Why** — Admin “Reset MFA” UI was disabling existing MFA, but runtime login checks did not consistently enforce re-enrollment for the next sign-in. This created confusion for lost-device recovery.

**What changed:**

- **Updated:** `src/auth/local-auth.ts` — login now evaluates MFA policy requirements directly from `employees.mfa_enforced` and `mfa_policy` (`global_enforce`, `enforce_for_admins`) in addition to adaptive signals and existing enrollment state.
- **Updated:** `web/js/views-stubs.js` — admin reset actions now perform `disable + enforce` in one flow so reset always means “fresh enrollment required at next login”.
- **Updated:** `web/js/views-stubs.js` — admin disable actions now clear enforcement along with MFA disable so “Disable MFA” truly removes MFA requirement.

### TBD — 2026-06-07 — Migration runner compatibility for older MySQL variants

**Why** — Some environments failed to start because migration `026_mfa_enforce_policy.sql` uses `ALTER TABLE ... ADD COLUMN IF NOT EXISTS`, which is not accepted by certain MySQL builds despite reporting 8.0-compatible behavior.

**What changed:**

- **Updated:** `src/db/migrate.ts` now retries migrations that fail with `ER_PARSE_ERROR` on `ADD COLUMN IF NOT EXISTS`.
- **Compatibility mode:** the fallback executes statements one-by-one and converts each `ALTER TABLE ... ADD COLUMN IF NOT EXISTS ...` into:
  1. `information_schema.COLUMNS` existence check
  2. conditional `ALTER TABLE ... ADD COLUMN ...` only when the column is missing
- **Scope:** fallback is activated only for this specific parser error signature; all other migrations still run normally (single batch) and still fail-fast on real SQL errors.
- **Outcome:** fresh and older servers can apply migration 026 without manual DB patching, preventing startup crash loops and Cloudflare `521` host errors caused by failed boot.

### TBD — 2026-06-07 — Adaptive / risk-based authentication engine (live)

**Why** — The adaptive auth schema and policy table have existed since migration 006, but the evaluation engine was never wired into the login flow. The `/evaluate` endpoint only checked `IP_RANGE` conditions. This implements the full authentication logic matrix.

**What changed:**

- **New:** `src/services/adaptive-auth-engine.ts` — policy evaluation engine supporting 10 condition types (`IP_RANGE`, `NETWORK_TYPE`, `DEVICE_MANAGED`, `NEW_DEVICE`, `IMPOSSIBLE_TRAVEL`, `COUNTRY`, `USER_ROLE`, `RISK_SCORE`, `SENSITIVE_APP`, `TOR_PROXY`). Returns `ALLOW / MFA / STEP_UP / BLOCK`. Decision priority: `BLOCK > STEP_UP > MFA > ALLOW`. Privileged roles (`ADMIN`, `SUPER_ADMIN`, `IT_OPS`, `SECURITY`) always receive at least `MFA` as a hard override.
- **Updated:** `src/auth/local-auth.ts` — `POST /auth/local/login` now calls the adaptive engine after password verification. `BLOCK` → HTTP 403 `ADAPTIVE_BLOCKED`. `MFA`/`STEP_UP` → MFA challenge (including `stepUp: true` flag). `MFA_ENROLL_REQUIRED` returned when policy demands MFA but user hasn't enrolled TOTP.
- **Updated:** `src/api/config-adaptive-auth.ts` — `POST /evaluate` replaced with an engine-backed evaluation; accepts `empId` + context and returns `decision`, `riskScore`, `signals`, and `matchedPolicies`.
- **New migration 027** — adds `STEP_UP` to `adaptive_auth_policies.action` enum; seeds 11 default policies covering the full authentication logic matrix (see §5.6).
- **ARCHITECTURE.md §5.1** — risk-based step-up marked Live; §5.6 added with full matrix, condition types, risk signals, and login flow description.

### TBD — 2026-06-07 — Exclude suspended users from directory sync and portal access

**Why** — Disabled AD accounts and admin-suspended users were still appearing in Universal Directory and could regain portal access on AD login.

**What changed:**

- **`src/fsm/states.ts`** — `PORTAL_ACCESSIBLE_STATES` / `isPortalAccessible()` shared helper (`ACTIVE`, `REACTIVATED` only).
- **`src/services/ad-sync.ts`**, **`src/services/google-sync.ts`** — inbound sync skips creating new users when the source account is disabled/suspended; existing linked users are marked `SUSPENDED_AUTO` with `DISABLED` identity links.
- **`src/api/admin-users.ts`** — `GET /api/admin/users` defaults to portal-accessible states; `state=SUSPENDED` or `includeInactive=1` reveals suspended rows.
- **`src/services/user-lifecycle.ts`** — admin suspend/unsuspend/terminate use valid FSM states (`SUSPENDED_HR`, `DEPARTED`).
- **`src/services/ad-auth.ts`**, **`src/auth/local-auth.ts`**, **`src/auth/middleware.ts`** — login blocked for non-accessible `ilg_state`; removed AD-login auto-reactivation of suspended users.
- **`web/js/views-stubs.js`**, **`web/js/api.js`** — Universal Directory Users tab defaults to **Available** filter; **All states** opt-in via `includeInactive`.

### TBD — 2026-06-08 — MFA enforcement policy and per-user MFA management

**Why** — Admins needed a way to require MFA for specific users or globally, and to reset/disable MFA directly from the user profile panel without the user needing to act.

**What changed:**

- **Migration 026** — adds `employees.mfa_enforced`, `mfa_enforced_at`, `mfa_enforced_by` columns and a new `mfa_policy` table for global settings (global_enforce, enforce_for_admins, grace_period_hours, allowed_methods).
- **New API routes** (`/api/admin/users`):
  - `POST /:empId/mfa/enforce` — set or clear per-user MFA enforcement flag.
  - `GET  /mfa-policy` — read global MFA policy key/value settings.
  - `POST /mfa-policy` — update global MFA policy settings.
- **MFA Methods page** (`Authentication → Strong Auth Methods`) — redesigned with: global enforcement policy form, per-user MFA search with Enforce / Remove Enforcement / Reset / Disable buttons.
- **User Profile Panel → MFA tab** — added Enforce MFA, Remove Enforcement, and Reset MFA (force re-enroll) buttons alongside existing Disable and Enroll actions.

---

### TBD — 2026-06-07 — Separate portal administrator from job designation

**Why** — `employees.role` holds HR/job designation (e.g. "Senior Executive - Human Capital") from directory sync. Portal console access (ADMIN / SUPER_ADMIN) is a separate duty and must not overwrite or display as designation.

**What changed:**

- **`employees.role`** — job designation only (from AD/HRMS/Google sync); shown as **Designation** in user profiles.
- **`local_accounts.role`** — portal access when `ADMIN` or `SUPER_ADMIN`; assigned only from **Identity → Administrators** (add from directory or create local account).
- **`src/services/local-admin.ts`** — `getPortalRole`, `assignPortalRole`, `revokePortalRole`; administrators list reads `local_accounts` only.
- **`src/api/admin-users.ts`** — `PATCH /:empId/role` updates portal access in `local_accounts` only; API returns `portal_role` (not designation).
- **`src/auth/middleware.ts`**, **`src/services/ad-auth.ts`** — Google/AD login session role resolved from portal assignment in `local_accounts`.
- **`src/api/me.ts`** — exposes `session.portalRole` for frontend admin gating.
- **`web/js/ui.js`**, **`web/js/app.js`**, **`web/js/views-admin.js`**, **`web/js/views-stubs.js`**, **`web/js/views-end-user.js`** — admin UI uses `portalRole`; profiles show Designation + read-only Portal Administrator.

### f632254 — 2026-06-07 — Persist SPA route and search across page refresh

**Why** — Refreshing the console reset the active page/sub-tab and cleared in-progress search filters.

**What changed:**

- **`web/js/ui.js`** — `syncAppUrl()` / `getAppTab()` for URL-backed routing; `persistSearch()` dispatches `input` after restore so filters re-apply.
- **`web/js/app.js`** — router reads/writes `?v=` + `?tab=` on navigate and startup; sub-tab defaults for applications, settings, home, audit, directory sync.
- **`web/js/views-end-user.js`**, **`web/js/views-admin.js`**, **`web/js/views-stubs.js`** — settings, audit, directory sync, and home tabs sync URL; search boxes wired after listeners.
- **`web/index.html`** — cache-bust query string for refreshed assets.

---

### 43827f3 — 2026-06-07 — Session UI fixes, search persistence, agent cleanup

**Why** — Post-refactor verification found a sessions table column bug, stale docs/dead agent code, and missing Cloudflare-aware IP capture; search boxes lost typed text on refresh.

**What changed:**

- **`web/js/views-end-user.js`** — fix Settings → Sessions column order (Device, Location, IP).
- **`src/auth/local-auth.ts`**, **`src/auth/middleware.ts`** — use `getClientIp()` for session IP and auth logging.
- **`web/js/ui.js`**, **`web/js/app.js`**, **`web/js/views-admin.js`**, **`web/js/views-stubs.js`** — `persistSearch()` keeps filter text across page refresh via `sessionStorage`.
- **Removed** — `web/js/device-context.js`, `src/utils/device-context.ts`, `scripts/device-context-agent.mjs`, `scripts/install-device-agent*`, `scripts/start-device-agent.bat`; trimmed unused DNS helpers from **`src/utils/request-context.ts`**.

---

### 37be907 — 2026-06-07 — Gmail-style session attribution (device + location, no agent)

**Why** — Workstation agents and X-Forwarded-For reverse-DNS rarely populated session hostname/MAC reliably; operators still need readable device and location context like Gmail security alerts.

**What changed:**

- **`migrations/024_drop_client_mac.sql`**, **`migrations/025_session_geo_device.sql`** — drop `client_hostname`, `client_local_ip`, `client_mac`; add `device_info`, `geo_location`.
- **`src/utils/ua-parser.ts`** — lightweight User-Agent → `Browser · OS` string.
- **`src/utils/ip-geo.ts`** — async ip-api.com geolocation after session create.
- **`src/auth/session.ts`**, **`src/auth/local-auth.ts`**, **`src/auth/middleware.ts`** — store `device_info` at login; enrich `geo_location` in background; use `getClientIp()` for public IP.
- **`src/api/me-actions.ts`**, **`src/api/admin-users.ts`** — session APIs return `device_info` + `geo_location` (removed `POST /api/me/sessions/device-context`).
- **`web/js/views-stubs.js`**, **`web/js/views-end-user.js`** — Sessions tables show Device, Location, IP.

---

### (pending) — 2026-06-07 — Google login errors shown on portal login page

**Why** — Google OIDC failures returned raw JSON in the browser; users could not see why sign-in failed.

**What changed:**

- **`src/auth/login-redirect.ts`** — redirects auth failures to `/login?authError=<code>`.
- **`src/auth/middleware.ts`**, **`src/auth/login-routes.ts`** — Google callback/initiation use login redirect instead of JSON errors; successful callback redirects to `returnTo` (including `/`).
- **`web/js/views-end-user.js`** — maps `authError` codes to user-visible alert messages on the login page.

---

### (pending) — 2026-06-07 — Google connector modal: Portal sign-in tab

**Why** — Directory sync and portal Google OAuth were split across two admin screens; operators expected one Google Workspace configuration surface.

**What changed:**

- **`web/js/views-stubs.js`** — Google Workspace edit modal adds **Portal sign-in** tab; save persists connector + Google OIDC settings.
- **`src/api/config-general-settings.ts`** — `GET/PUT /google-oidc` allowed for `ADMIN`+.

---

### (pending) — 2026-06-07 — Multi-domain Google Workspace sync + portal login

**Why** — Lenskart operates multiple Google Workspace domains (`lenskart.com`, `lenskart.in`, `dealskart.in`, …) on one tenant; single-domain OIDC checks blocked users on secondary domains.

**What changed:**

- **`src/auth/google-domains.ts`** — shared parse/validate helpers for multi-domain allowlists.
- **`src/auth/google-oidc-config.ts`**, **`login-routes.ts`**, **`middleware.ts`** — merge Authentication + Directory connector domains; validate email domain on callback; omit Google `hd=` when multiple domains configured.
- **`src/services/google-directory-config.ts`**, **`src/api/iga.ts`**, **`web/js/views-stubs.js`** — connector **Workspace domains** field accepts one domain per line; same list drives portal login when OIDC domains are unset.
- **`migrations/022_google_oidc_multi_domain.sql`** — widen `general_settings.google_oidc_hosted_domain` to 1000 chars.
- **`web/js/views-admin.js`** — Authentication page uses multi-line domain editor.

---

### (pending) — 2026-06-07 — Fix SAML AuthnRequest Issuer parse on SSO resume (redirect binding)

**Why** — After portal login, `/saml/resume/:id` returned `Could not determine Service Provider from SAMLRequest` for Zoho and other SPs using HTTP-Redirect binding, because Issuer extraction only base64-decoded the request instead of DEFLATE-inflating it first.

**What changed:**

- **`src/saml/idp.ts`** — `decodeAuthnRequestXml()` handles redirect (deflate+base64) and post (base64 XML) bindings; `extractIssuerFromAuthnRequest()` uses it.
- **`src/api/saml.ts`** — normalizes stored query/body params; caches `spEntityId` in the pending Redis payload as a resume hint.

---

### (pending) — 2026-06-07 — `check-user-sso.sh` diagnostic for SP-initiated login

**Why** — Admins need a quick read-only check (employee, local account, Zoho policy grant, SAML keys) before testing Zoho SP-initiated SSO for a user.

**What changed:**

- **`scripts/check-user-sso.sh`** — `bash scripts/check-user-sso.sh <email> [app-slug]` prints pass/fail for SSO readiness.

---

### (pending) — 2026-06-07 — SP-initiated SSO redirects to portal login (local + Google)

**Why** — Unauthenticated users hitting `/saml/sso` (e.g. Zoho login page) were hard-redirected to `/auth/google`, which blocked local-password users and failed when Google OIDC was not configured.

**What changed:**

- **`src/api/saml.ts`** — unauthenticated SP-initiated SSO now redirects to `/login?returnTo=/saml/resume/<id>` instead of `/auth/google`.
- **`web/js/views-end-user.js`** — login page honors `returnTo` after local password / MFA success; Google button preserves `returnTo`; SSO resume shows “Sign in to continue to your application.”

---

### (pending) — 2026-06-07 — Admin GUI Google OIDC configuration with DB-backed overrides

**Why** — Google sign-in troubleshooting required SSH + `.env` edits for OAuth client fixes, and teams often had the OAuth web-client JSON downloaded from Google Cloud Console but no direct in-product place to apply it.

**What changed:**

- **`migrations/021_google_oidc_gui_settings.sql`** — adds `general_settings.google_oidc_client_id`, `google_oidc_client_secret`, `google_oidc_hosted_domain`.
- **`src/api/config-general-settings.ts`** — adds `GET/PUT /api/admin/general-settings/google-oidc`; `PUT` accepts direct fields or pasted OAuth JSON (`web.client_id`, `web.client_secret`).
- **`src/auth/google-oidc-config.ts`** — central effective-config resolver (`general_settings` override → `.env` fallback) + configured-state helper.
- **`src/auth/login-routes.ts`**, **`src/auth/middleware.ts`** — `/auth/google` + callback now use effective Google OIDC config from DB/env.
- **`web/js/views-admin.js`**, **`web/js/api.js`** — Authentication page now includes a Google OIDC form in GUI (client ID, secret, hosted domain, optional OAuth JSON paste).
- **`src/api/admin-dashboard.ts`** — dashboard Google OIDC status now reflects DB override + env fallback, not env-only.

---

### (pending) — 2026-06-07 — AD group sync auto-discovery + stronger member mapping

**Why** — AD group sync runs were importing users but returning 0 group imports in many setups because `syncGroups` was blank (treated as skip) and member resolution depended mostly on AD link/email fields.

**What changed:**

- **`src/services/group-sync.ts`** — AD group sync now defaults blank `syncGroups` to auto-discover up to 200 security groups (same behavior as `*`), improves same-name synced-group upsert, and resolves members by `employeeID` / UPN fallback.
- **`src/adapters/ad-adapter.ts`** — `listGroupMemberUsers()` now reads `userPrincipalName` and `employeeID` in addition to `sAMAccountName` / `mail`.
- **`src/services/ad-sync.ts`** — inbound run summary now reports AD group sync as auto-all mode when `syncGroups` is blank.
- **`web/js/views-stubs.js`** — AD connector scope hint updated: blank Sync Groups means auto-sync (up to 200 security groups).

---

### (pending) — 2026-06-07 — Migration 020: normalize Zoho slug/name variants for policy gating

**Why** — Some environments had Zoho Mail created as slug `zoho_mail` / name `Zoho_mail` instead of `zoho-mail`. Migrations `017/019` targeted `zoho-mail` only, so those variant rows remained `all_active=true` / `visibility='PUBLIC'`, causing users to see Zoho without explicit policy grants.

**What changed:**

- **`migrations/020_fix_zoho_slug_variants_restricted.sql`** — forces policy gating for Zoho slug/name variants by setting `saml_service_providers.entitlement_rule = {all_active:false}` and `applications.visibility = 'RESTRICTED'` for `zoho-mail`, `zoho_mail`, and normalized name `zoho mail`.

---

### (pending) — 2026-06-07 — Migration 019: force Zoho Mail policy-gated in DB

**Why** — Migration `017` ran on the server but its `WHERE JSON_EXTRACT(...) = true` clause did not match on the running MySQL version, leaving `applications.visibility = 'PUBLIC'` and `entitlement_rule.all_active = true`. The migration runner skips already-applied files by name even when content changes, so `017` can never re-run. `019` fixes the data unconditionally.

**What changed:**

- **`migrations/019_fix_zoho_restricted.sql`** — unconditionally sets `saml_service_providers.entitlement_rule = {all_active:false}` and `applications.visibility = 'RESTRICTED'` for `zoho-mail`.

---

### `633f23b` — 2026-06-07 — AD corporate login: UPN bind + circuit-breaker isolation

**Why** — AD password login still failed for synced users because verification only tried sAMAccountName/DN lookup, wrong-password attempts could trip the AD circuit breaker, and login required a pre-existing identity link.

**What changed:**

- **`src/adapters/ad-adapter.ts`** — direct UPN/email bind (`verifyUserCredentialsByEmail`); credential checks bypass circuit breaker; multi-principal bind fallback (UPN, mail, DN).
- **`src/services/ad-auth.ts`** — login retries configured/StartTLS/LDAPS; case-insensitive email lookup; identity-link auto-backfill after successful auth; redacted connector bind password falls back to `.env`.

---

### `07bc5c9` — 2026-06-07 — Application Access Policy: identity group assignments

**Why** — Admins created groups under **Identity → Groups** (e.g. "zoho mail") but the **Assign Application Access** modal only listed tag groups, so the group never appeared in the dropdown.

**What changed:**

- **`migrations/018_identity_group_app_access.sql`** — `app_access_assignments.assignment_type` adds `GROUP` (targets `groups.id` / `group_members`).
- **`src/services/app-access-policy.ts`** — policy checks and grants honor identity-group membership; validates assignment targets.
- **`src/api/config-app-access-policy.ts`** — assignments list resolves identity group names.
- **`web/js/views-stubs.js`** — group-based assignment dropdown lists **Identity Groups** and tag groups.

---

### `a046a59` — 2026-06-07 — Fix AD login stale hash + writeback retry exhaustion

**Why** — Two follow-up bugs: (1) users with an existing `local_accounts` row whose password changed in AD could not log in because the stale-hash check never fell through to AD auth; (2) the writeback retry loop re-threw any non-"requires LDAPS" error (e.g. connection refused on StartTLS attempt) instead of continuing to the LDAPS attempt, so only one of three modes was ever tried.

**What changed:**

- **`src/auth/local-auth.ts`** — try AD corporate auth when local hash verify fails (not only when account is absent).
- **`src/services/password-writeback.ts`** — all three connection-mode attempts (configured / StartTLS / LDAPS) now always run; error from each attempt is collected and the aggregate message is thrown only after all three fail.

---

### `e6b2ee2` — 2026-06-07 — AD-synced login + password writeback reliability

**Why** — Employees imported from AD could not sign in at `/login` (no `local_accounts` row) and admin password reset often failed to update AD when the connector used plain LDAP or identity links were missing.

**What changed:**

- **`src/services/ad-auth.ts`** — LDAP bind fallback for AD-synced employees; provisions `local_accounts` on first successful AD login.
- **`src/auth/local-auth.ts`** — tries AD corporate auth when no local account exists.
- **`src/adapters/ad-adapter.ts`** — `verifyUserCredentials()` for read-only AD password checks.
- **`src/services/password-writeback.ts`** — export `ensureWritebackIdentityLinks()`; AD writeback resets circuit breaker and retries StartTLS/LDAPS; clearer error when encryption is required.
- **`src/api/admin-users.ts`** — resolve identity links / emp_id migration before local reset + writeback.

---

### `4ba8522` — 2026-06-07 — AD password reset: verify with user bind after unicodePwd modify

**Why** — Admin reset showed AD SUCCESS while the domain password was unchanged; LDAP modify alone was not verified before reporting success.

**What changed:**

- **`src/adapters/ad-adapter.ts`** — after `unicodePwd` replace, bind as the target user on the same DC; fail writeback if verification bind fails.

---

### `2815b1f` — 2026-06-07 — Fix MySQL reserved word `system` breaking password writeback

**Why** — Password reset showed `WRITEBACK` SQL syntax error because `system` is reserved in MySQL 8+ and was not backtick-quoted in `getIdentityLinksForEmp` and related queries.

**What changed:**

- **`src/utils/outbox.ts`**, **`src/api/admin-users.ts`**, **`src/api/employees.ts`**, **`src/api/internal.ts`**, **`src/services/outbox-worker.ts`** — quote `` `system` `` column in all `identity_links` / `adapter_outbox` SQL.

---

### `c1ac5ec` — 2026-06-07 — Admin password reset: AD/Google writeback + persistent UI results

**Why** — Reset only updated Local when AD/Google identity links were missing; success/failure feedback flashed away because the profile drawer re-rendered the Password Reset tab immediately after reset.

**What changed:**

- **`src/services/password-writeback.ts`** — backfill AD and Google identity links from `email_corp` before writeback; SKIPPED rows when connectors are active but no directory user matches.
- **`src/services/google-sync.ts`** — `backfillGoogleIdentityLinkIfMissing()` (mirrors AD profile backfill).
- **`web/js/views-stubs.js`** — persist per-system reset results on the tab; background profile refresh only; surface API `results`/`summary` on HTTP 400.

---

### `07bc5c9` — 2026-06-07 — Fix app launcher showing apps without Application Access Policy grant

**Why** — Users such as `test.a` saw Zoho Mail on *All Applications* even when no assignment existed, because the seeded SAML app used `entitlement_rule.all_active = true` and the home page merged the full IGA catalog into launch tiles.

**What changed:**

- **`src/services/app-access-policy.ts`** — `appRequiresExplicitGrant()`, `canUserLaunchApp()`; mirrored SAML apps default to `visibility = RESTRICTED`.
- **`src/api/apps.ts`**, **`src/api/saml.ts`** — unified launch entitlement via `canUserLaunchApp`.
- **`web/js/views-end-user.js`** — home launcher lists only `GET /api/apps` results; catalog browse stays on *Request Access*.
- **`migrations/017_zoho_policy_gated_access.sql`** — Zoho Mail policy-gated (`RESTRICTED`, `all_active = false`).

---

### `60ec800` — 2026-06-07 — Admin password reset: local + AD/Google writeback fixes

**Why** — Password reset appeared to succeed but did not change login credentials; AD writeback searched by `employeeID` instead of identity link `external_id`, and Google writeback ignored connector admin impersonation.

**What changed:**

- **`src/api/admin-users.ts`** — `asyncHandler` on reset route; auto-provision `local_accounts` when missing; fail clearly when nothing updated; fix `password_writeback_log` column (`ts`).
- **`src/services/password-writeback.ts`** — use active AD/Google connector config; AD reset via `sAMAccountName` from identity link.
- **`src/adapters/ad-adapter.ts`** — `setUserPassword()` (LDAPS/StartTLS required).
- **`web/js/views-stubs.js`** — password tab clarifies local `/login` vs SSO targets.

---

### `ec07102` — 2026-06-07 — AD group directory sync: discovery + reporting

**Why** — AD connector sync imported users but groups never appeared; sync history had no group line because `syncGroups` was often unset and group LDAP lookup was limited to the user search base.

**What changed:**

- **`src/adapters/ad-adapter.ts`** — `findGroup` falls back to domain root; `listDirectoryGroups()` for `syncGroups = *`.
- **`src/services/group-sync.ts`** — resolve `*` / `ALL` to up to 200 security groups.
- **`src/services/ad-sync.ts`** — always append group sync status to inbound summary (including "skipped" when unset).
- **`web/js/views-stubs.js`** — AD connector **Sync Scope** tab with Sync Groups help text.

---

### `65a9351` — 2026-06-07 — Group members modal: fix emp_id collation mismatch

**Why** — `GET /api/admin/groups/:id` (Manage Members modal) failed with `ER_CANT_AGGREGATE_2COLLATIONS` because `group_members.emp_id` used `utf8mb4_0900_ai_ci` while `employees.emp_id` uses `utf8mb4_unicode_ci`.

**What changed:**

- **`migrations/016_group_members_collation_fix.sql`** — align `group_members.group_id` and `emp_id` to `utf8mb4_unicode_ci`.
- **`src/api/config-groups.ts`** — COLLATE on employees JOIN; defensive empty-member fallback; COLLATE on member-count subquery.

---

### `534b531` — 2026-06-07 — Groups list: fix connector_id collation mismatch

**Why** — `GET /api/admin/groups` failed with `ER_CANT_AGGREGATE_2COLLATIONS` because migration 014 added `groups.connector_id` with MySQL 8 default `utf8mb4_0900_ai_ci` while `connectors.id` uses `utf8mb4_unicode_ci`.

**What changed:**

- **`migrations/015_groups_collation_fix.sql`** — align `groups.connector_id` and `external_id` to `utf8mb4_unicode_ci`.
- **`src/api/config-groups.ts`** — COLLATE on connectors JOIN; treat collation errors as fallback to legacy list.

---

### `f15db28` — 2026-06-07 — Groups API: hardened list fallback

**Why** — `/api/admin/groups` could still return 500 when migration 014 columns were missing or the extended JOIN query failed on a long-lived DB volume.

**What changed:**

- **`src/api/config-groups.ts`** — extended list uses raw `query` with explicit fallback to legacy SQL; normalizes `member_count` / dates for JSON; lazy-imports sync service on `POST /sync` only.
- **`src/services/group-sync.ts`** — `isGroupSyncSchemaReady()` probes `SELECT source_system FROM groups LIMIT 0` instead of `information_schema` (never throws; treats probe errors as not ready).

---

### `e8d525f` — 2026-06-07 — Groups: member management + Google/AD directory sync

**Why** — Identity Groups page had no way to add members; operators expected groups to mirror Google Workspace and Active Directory.

**What changed:**

- **`migrations/014_group_directory_sync.sql`** — `groups.source_system`, `external_id`, `connector_id`, `last_synced_at`.
- **`src/services/group-sync.ts`** — mirrors configured Google / AD groups into `groups` + `group_members`; hooked into `google-sync` and `ad-sync`.
- **`src/adapters/ad-adapter.ts`** — `findGroup`, `listGroupMemberUsers` for AD group membership import.
- **`POST /api/admin/groups/sync`** — manual directory group sync from admin UI.
- **`web/js/views-stubs.js`** — Groups page: Manage Members (search + add/remove), Sync from Directory, source badges; AD connector **Sync Groups** field.

### `2de9f80` — 2026-06-07 — App Access Policy: populate application dropdown from SAML catalog

**Why** — Assign Application Access modal showed an empty application list because SAML SPs lived only in `saml_service_providers`, not `applications`.

**What changed:**

- **`src/services/app-access-policy.ts`** — `syncSamlAppsToCatalog()` mirrors SAML SPs into `applications` on read; `listAssignableApplications()` powers the admin dropdown.
- **`GET /api/admin/app-access-policy/applications`** — returns assignable apps for the policy UI.
- **`web/js/views-stubs.js`** — modal reloads catalog on open; empty-state hints for apps and tag groups.

### `91d4afa` — 2026-06-06 — Application Access Policy admin page

**Why** — Administrators needed a dedicated page to grant application access by user or tag group, configure group-access approval workflows, and retain an audit trail for requests, approvals, provisioning, and revocations.

**What changed:**

- **`migrations/013_app_access_policy.sql`** — `tag_groups`, `tag_group_members`, `app_access_assignments`, `app_group_access_workflows`, `app_access_audit_log`; extends `access_requests.item_type` with `APP_ACCESS`.
- **`src/services/app-access-policy.ts`** — assignments, workflow resolution, SAML policy entitlement checks, fulfillment, audit logging.
- **`src/api/config-app-access-policy.ts`** — admin REST API at `/api/admin/app-access-policy`.
- **`src/services/access-request-workflow.ts`** — `APP_ACCESS` uses configured workflows; fixes request status (`PENDING`) and approval decision values (`APPROVED`/`REJECTED`); provisions access on final approval.
- **`src/api/apps.ts`**, **`src/api/saml.ts`** — honour policy-based assignments alongside entitlement rules.
- **`web/js/views-stubs.js`** — **Application Access Policy** page (Assignment · Workflow · Audit tabs).
- **`web/js/api.js`**, **`web/js/app.js`** — route under **Access Model** + API client methods.

### `e54e47d` — 2026-06-06 — Persist SAML signing keys across container rebuilds

**Why** — Zoho SAML launch failed with signature verification mismatch because the IdP signing certificate rotated after API container recreation.

**What changed:**

- **`docker-compose.dev.yml`**, **`docker-compose.yml`**, **`docker-compose.prod.yml`** — mount named volume `saml-keys` at `/app/data/saml` for `lilg-api`.
- Added deployment/runbook notes that SAML key material must persist to keep SP trust intact.

### `9bc181e` — 2026-06-06 — User Directory: admin MFA management for local users

**Why** — Admins needed GUI controls to create local users and manage MFA setup directly from the Unified Directory profile drawer.

**What changed:**

- **`src/api/admin-users.ts`** — adds admin MFA endpoints per user (`/mfa`, `/mfa/enroll`, `/mfa/confirm`, `/mfa/disable`, `/mfa/regenerate-codes`) and includes `mfaStatus` in `GET /api/admin/users/:empId`.
- **`web/js/api.js`** — adds `adminMfa*` client methods.
- **`web/js/views-stubs.js`** — profile drawer adds new **MFA** tab with enrollment QR, confirm code, disable, and regenerate backup codes.

### `pending` — 2026-06-06 — Restrict IdP metadata to ADMIN+

**Why** — Regular users (USER role) could open `/saml/metadata` and see the metadata URL in Account → Capabilities and the profile dropdown.

**What changed:**

- **`GET /saml/metadata`** — requires authenticated ADMIN+ session (no longer public).
- **`GET /api/me`** — `capabilities.metadataUrl` omitted unless caller is ADMIN+.
- Profile dropdown and Account capabilities panel hide SAML metadata for non-admins automatically.

### `9599c4b` — 2026-06-06 — SAML SP registration: metadata XML upload

**Why** — Register SAML Application required hand-typing Entity ID and ACS URL; vendors (Zoho, AWS, etc.) provide a metadata XML file.

**What changed:**

- **`src/saml/parse-sp-metadata.ts`** — parses SP `EntityDescriptor` via samlify; prefers HTTP-POST ACS binding.
- **`POST /api/admin/saml-apps/parse-metadata`** — super-admin endpoint returns extracted fields.
- **`web/js/views-admin.js`** — Register/Edit SAML modal: upload `.xml` or paste metadata, auto-fills SP fields.
- **`web/js/views-stubs.js`** — SAML integration wizard SP step gets the same upload/paste control.

### `7ab97f3` — 2026-06-06 — Google connector UI: GOOGLE type alias + Sync Scope tab

**Why** — Seeded `google-workspace` connector uses `connector_type = GOOGLE`; the edit modal only registered fields under `GOOGLE_WORKSPACE`, so OU/group/user scope fields never appeared.

**What changed:**

- **`web/js/views-stubs.js`** — `normalizeConnectorType()` maps `GOOGLE` → `GOOGLE_WORKSPACE`; Connection / Sync Scope tabbed modal; cache-bust query string in `index.html`.
- **`src/api/iga.ts`** — connector test treats `GOOGLE` and `GOOGLE_WORKSPACE` identically.

### `38f20c6` — 2026-06-06 — Google connector: fix domain-wide delegation auth + clearer errors

**Why** — Test Connection returned `unauthorized_client` when Admin Console delegation only authorized `admin.directory.user` (code requested extra scopes) or when Admin Email was missing / set to the service account.

**What changed:**

- **`src/services/google-directory-config.ts`** — request only delegated scopes (`user` always; `group.readonly` only when Sync Groups set); require Workspace super-admin impersonation email; `formatGoogleAuthError()` with Client ID + scope checklist.
- **`src/api/iga.ts`** — Google test returns `GOOGLE_AUTH_FAILED` with actionable message.
- **`web/js/views-stubs.js`** — domain-wide delegation setup hint + Admin Email field guidance.

### `f50768b` — 2026-06-06 — Google Workspace connector: OU / group / user sync scope

**Why** — Directory Sync imported every Google user with no way to limit inbound sync to specific organisational units, groups, or named accounts (AD already had `targetOu`).

**What changed:**

- **`src/services/google-directory-config.ts`** — `resolveGoogleSyncScope()`, `buildGoogleJwtAuth()`, `listScopedGoogleUsers()` (AND across non-empty OU / group / user filters; optional `includeSubOrgUnits`).
- **`src/services/google-sync.ts`** — reads per-connector `config_json` instead of global `.env` SA key; inbound uses scoped user list; outbound provisions to `provisionOrgUnit`.
- **`src/api/iga.ts`** — `POST /api/iga/connectors/:id/test` for `GOOGLE_WORKSPACE` performs a live Admin SDK probe and reports how many users match the configured scope.
- **`web/js/views-stubs.js`** — Google connector modal adds **Sync Scope** fields: OUs, groups, users, provision OU, include sub-OUs checkbox.

### `97424f5` — 2026-05-24 — Integration setup wizard (SAML + OIDC) replaces ad-hoc "+ Add" modals

**Why** — Clicking *+ Add* on a pre-built integration just showed an info dialog or a flat form — there was no guided setup, no SP detail capture, and no success/test step. miniOrange and Entrust both ship a step-by-step wizard, which the previous flow lacked.

**What changed:**

- **`web/js/views-stubs.js`** — adds `runWizard()` (shared multi-step modal runner), `openSamlWizard(app)`, `openOidcWizard(app)`, `VENDOR_TIPS` table with per-vendor setup steps for Slack, Zoom, Google Workspace, GitHub, Teams, Jira, AWS (generic fallback for the rest).
  - **SAML wizard**: Overview → IdP Details (copy-from-us URLs) → SP Configuration (paste from vendor: Entity ID, ACS, SLO, NameID format, slug) → Activate (review + create + success screen with test launch link).
  - **OIDC wizard**: Overview → Redirect URIs → Advanced (grants, scopes, token auth) → Review (register and reveal Client ID / Secret in the same modal).
- **`web/css/styles.css`** — `.modal-wizard`, `.wizard-stepper` (pill-style numbered progress), `.wizard-success`, `.wiz-readonly-input` with copy buttons, and matching responsive styles.

### `e8b9646` — 2026-05-24 — System Health page: fix false DB/Redis ERROR + working refresh

**Why** — Backend returned `{ db: true, redis: true }` but the frontend compared `h.db?.status === 'ok'`, so health pills always rendered as ERROR even when both services were fine. Refresh button referenced a non-existent `#sys-body` and uptime under 1h showed `0h`.

**What changed:**

- **`src/api/config-system-health.ts`** — returns `{ db: { ok, latency_ms }, redis: { ok, latency_ms }, outbox: {pending, processing, done, dead}, connectors: [...], migrations: [...], uptime_seconds }`.
- **`web/js/views-stubs.js`** — `serviceOk()` accepts boolean OR `{ ok }` OR `{ status:'ok' }`; uptime formatter shows seconds/minutes/hours; refresh button now actually re-fetches.

### `f2b431e` — 2026-05-24 — Fix OIDC integration add (response_types + catalog link)

**Why** — Registering an OIDC client from the pre-built integration catalog returned 500: `INSERT` omitted required `response_types` column. Integration add also did not create a row in the application catalog.

**What changed:**

- **`POST /api/admin/oidc-clients`** — always inserts `response_types`; optional `catalog_slug` + `category` auto-create/link `applications` row via `app_id`.
- **`viewOidcApps`** — passes catalog metadata on + Add; validates redirect URI for authorization_code; scrolls to registered clients after success.

### `27ccbe9` — 2026-05-24 — OIDC clients API: schema-tolerant reads/writes

**Why** — `/api/admin/oidc-clients` returned 500 on pam-2 when migration 010 had not yet applied: queries assumed `name` and `token_endpoint_auth_method` columns that may be missing on partially-migrated schemas.

**What changed:**

- **`src/api/config-oidc-clients.ts`** — introspects `information_schema` at runtime; SELECT aliases missing columns; INSERT branches for pre-007, post-007, and post-010 schemas.

### `8fb0537` — 2026-05-24 — Schema fixes (010/011) + OIDC page redesign + role entitlements fix

**Why** — Partial migration 007 left `oidc_clients` columns inconsistent on pam-2; notification service expected columns missing from migration 003; role entitlement POST used a non-existent `id` column; OIDC admin page used Clearbit CDN logos (blocked in airgapped deploys) and tab UX was awkward.

**What changed:**

- **`migrations/010_oidc_clients_schema_fix.sql`** — idempotent `name` backfill + `token_endpoint_auth_method` rename/add.
- **`migrations/011_notifications_schema_fix.sql`** — adds service-layer columns to `notifications` + index on `recipient_emp_id`.
- **`src/api/config-business-roles.ts`** — `INSERT IGNORE INTO role_entitlements (role_id, entitlement_id)` (composite PK, no `id`).
- **`web/js/views-stubs.js`** — unified OIDC page (registered clients + inline pre-built catalog); letter-avatar icons instead of Clearbit CDN.

### `7970a96` — 2026-05-24 — IGA application catalog CRUD + admin UI

**Why** — Application catalog was read-only in the admin console; admins could not register, edit, or retire apps from the UI.

**What changed:**

- **`PUT /api/iga/applications/:id`** — partial update (name, description, icon, category, visibility, SSO/provisioning flags, active).
- **`DELETE /api/iga/applications/:id`** — SUPER_ADMIN only.
- **`web/js/views-admin.js`** — full catalog UI: search/filter, register/edit modal, activate/deactivate, delete.
- **`web/js/api.js`** — `createIgaApp`, `updateIgaApp`, `deleteIgaApp` client methods.
- **`web/js/views-stubs.js`** — OIDC catalogue letter-avatar icons; system health connector table fixes.

### `23d5fb2` — 2026-05-24 — Admin console UI polish: line-icon system + cache-control

**Why** — User reported the admin GUI looked unfinished and asked for miniOrange / Entrust-grade polish. Emoji glyphs (`◍`, `⛨`, `🏠`, etc.) used as nav and stat icons were the most visible quality regression; sidebar items had no icons at all; and deployed UI changes did not show up because static assets were cached aggressively by browsers.

**What changed:**

- **`web/js/icons.js`** *(new)* — Lucide/Phosphor-style inline SVG icon library (≈40 line icons), 24×24 viewBox, 1.6 stroke, `currentColor`. Used by every nav item, stat card, and topnav button.
- **`web/js/app.js`** — every route in `ROUTES` now declares `icon`; admin sidebar group headers gained a per-group icon; admin top-nav `Admin` button is now an Entrust-style pill with icon; collapsed-sidebar chevron uses SVG.
- **`web/js/views-admin.js`**, **`web/js/views-stubs.js`** — `statCard` accepts an icon name; dashboard tiles + Risk + MFA Methods cards now use SVG line icons instead of geometric Unicode glyphs. MFA Methods stat card structure aligned with the standard `auto 1fr` grid.
- **`web/css/styles.css`** — new `.i { 18×18 }` SVG class; refined `.admin-sidebar` typography (text-muted by default, primary on hover/active, 3px left border in active state); user-sidebar nav-icon switched from emoji to SVG; `.admin-sidebar.collapsed` now hides labels but keeps icons centred; new `.admin-pill` topnav pill; `.sidebar-toggle-btn` redesigned as a bordered chip; `.stat-card .stat-icon .i` sized for the 44px tile.
- **`web/index.html`** — cache-bust query param on entry `app.js` / `styles.css`; theme-color meta.
- **`src/index.ts`** — `express.static` sends `Cache-Control: no-cache, must-revalidate` for `.js`, `.css`, `.html` so deployed changes always show after a single refresh (no fingerprinting needed for this small SPA).

**Reference:** miniOrange admin console (group sidebar with icons + collapse, KPI tiles), Entrust Identity (dark navy topnav with right-aligned admin pill, line-icon system, generous whitespace).

### `841dfab` — 2026-05-24 — Admin GUI fix: hidden user sidebar + MFA boolean stat

**Why** — In admin mode both the user sidebar (`#user-sidebar`) and admin sidebar were rendering side-by-side because `.user-sidebar.hidden` had no CSS rule, breaking the 240/1fr admin grid into a 3-cell layout (user nav top-left, admin nav top-right, content below). Separately, the MFA Methods page rendered the literal string `false` because `status?.enrolled ?? 0` does not coerce a boolean.

**What changed:**

- **`web/css/styles.css`** — add `.user-sidebar.hidden { display: none; }` (parity with `.admin-sidebar.hidden`).
- **`web/js/views-stubs.js`** (`viewMfaMethods`) — derive enrolled count from `status.methods.length`, render an explicit Active/Pending/Not enrolled badge, never display `status.enrolled` directly as a number.

### `ded9501` — 2026-05-24 — pam-2 deploy model: sync-repo.sh + deploy.sh (no local edits on server)

**Why** — Repeated `git pull` failures on pam-2 (`local changes would be overwritten`) from manual script patches; deploy workflow was undefined.

**What changed:**

- **`scripts/sync-repo.sh`** — `git fetch` + `git reset --hard origin/main` (`.env` gitignored, untouched).
- **`scripts/deploy.sh`** — standard pam-2 entry point: sync + `restart-api.sh`.
- **§11 / §12** — document deploy-only server model; replace bare `git pull` with `deploy.sh`.

### `1d9b177` — 2026-05-24 — Fix Compose v2 install URL (v2.24.9 404) + v1 fallback never aborts

- **`install-compose-v2.sh`** — default pin `v2.36.1` (v2.24.9 removed from GitHub); fallback to `/latest/download/`; verify `docker compose version` after install.
- **`idp_ensure_compose_v2`** — install failure no longer aborts `restart-api.sh`; falls back to v1 `create`+`start`.

### `03f23d4` — 2026-05-24 — ContainerConfig fix v2: compose rm ghosts + auto-install Compose v2 + create/start on v1

**Why** — `restart-api.sh` still failed: compose v1 left ghost containers (`504b9cb60f54_idp-api`) that `docker rm idp-api` did not remove; `up` still hit recreate/ContainerConfig.

**What changed:**

- **`idp_rm_stale_api`** — also runs `compose rm -f -s lilg-api` and removes all containers matching `name=idp-api` / `name=lilg-api`.
- **`idp_ensure_compose_v2`** — `restart-api.sh` auto-installs Compose v2 plugin when only v1.29 is present.
- **`idp_compose_start_api`** — on v1, uses `compose create` + `docker start idp-api` instead of `up` (avoids recreate code path).

### `20de138` — 2026-05-24 — Permanent ContainerConfig workaround: compose wrapper scripts

**Why** — Every `docker-compose up -d --build lilg-api` on pam-2 hit `KeyError: ContainerConfig` because compose v1.29 cannot recreate containers after rebuild.

**What changed:**

- **`scripts/compose-lib.sh`** + **`scripts/compose.sh`** — shared wrapper: prefers `docker compose` v2, auto-`docker rm -f idp-api lilg-api` before `up --build`.
- **`dev-up.sh`** — execs `scripts/compose.sh` (use `./dev-up.sh` instead of raw docker-compose).
- **`scripts/restart-api.sh`**, **`fix-and-start.sh`**, **`reset-and-up.sh`** — use compose-lib; removed `--force-recreate` from reset-and-up.
- **§11 / §12** — document preferred deploy commands.

### `910aa5c` — 2026-05-24 — Universal Directory profile drawer + migration 009 identity_links

**Why** — User profile panel was a cramped modal; `identity_links` table was missing on migration-only DB volumes (schema.sql init path had it, migrations folder did not).

**What changed:**

- **Migration `009_identity_links.sql`** — creates `identity_links` aligned with `schema.sql` (`ACTIVE|DISABLED|DELETED|ORPHAN`, `uk_system_external`).
- **`src/api/admin-users.ts`** — profile endpoint wraps identity_links / sessions / writeback queries in try/catch so a missing table never 500s the drawer.
- **`web/js/views-stubs.js`** — Universal Directory user profile rebuilt as a **slide-in drawer** (avatar header, tabbed sections: Overview, Identity Links, Sessions, Password Reset, Writeback Log).
- **`web/css/styles.css`** — profile panel overlay, drawer, tabs, and action-bar styles.

### `63bd7b1` — 2026-05-24 — End-user portal UX: JumpCloud-style sidebar, identity-first login, app favorites

**Why** — End-user experience still felt like an admin console; login and home needed to match JumpCloud / miniOrange user-portal patterns.

**What changed:**

- **`web/js/app.js`** — end-user **My Portal** left sidebar (All Applications, Request Access, Approvals with task badge, My Access, Security); admin sidebar **collapse toggle** (persisted in `localStorage`); `user-mode` / `admin-mode` shell classes.
- **`web/js/views-end-user.js`** — **identity-first login** (email → password with avatar); **Home** redesign with search, All Apps / Favorites tabs, star-to-favorite (`localStorage idp_fav_apps`), merged entitled + catalog tiles.
- **`web/css/styles.css`** — styles for user sidebar, admin collapse, auth avatar chip, app favorites, home tabs/toolbar.

### `6e8515d` — 2026-05-24 — Deploy scripts: remove orphan lilg-api + runbook for network mismatch

- **`scripts/restart-api.sh`** / **`scripts/fix-and-start.sh`** — also remove orphan `lilg-api` container created when someone runs root `docker-compose.yml` instead of `docker-compose.dev.yml` on pam-2.
- **§12.2 Known issues** — document `EAI_AGAIN mysql` / `No such container: idp-api` symptoms and fix.

### `e00665b` — 2026-05-24 — doc: log a8daf21 migration 007 fix in change log

### `a8daf21` — 2026-05-24 — Fix migration 007: idempotent OIDC/workflow DDL + valid timestamps

**Why** — `007_fix_oidc_workflows.sql` crashed API startup on pam-2: `DEFAULT UTC_TIMESTAMP()` is invalid MySQL syntax for `CREATE TABLE`, and the first partial run left `oidc_clients.name` in place so every restart hit `Duplicate column name 'name'`.

**What changed:**

- **`migrations/007_fix_oidc_workflows.sql`** (never successfully applied — safe to rewrite):
  - Guard `ADD COLUMN name` and `CHANGE COLUMN token_endpoint_auth` with `information_schema` checks (idempotent after partial apply).
  - Replace `DEFAULT UTC_TIMESTAMP()` with `DEFAULT CURRENT_TIMESTAMP` / `ON UPDATE CURRENT_TIMESTAMP` on `workflow_definitions`.

### `e3b54d0` — 2026-05-24 — doc: log ba09929 in change log

- **Migration `008_local_account_roles.sql`** — expands `local_accounts.role` enum to `USER | MANAGER | HRBP | ADMIN | SUPER_ADMIN` so non-admin local identities can sign in.
- **`src/api/admin-users.ts`** — full unified directory API:
  - `GET /` — list with `q`, `state`, `source` filters and aggregated identity sources per employee.
  - `GET /:empId` — profile with identity links, recent sessions (`idp_sessions`), writeback log.
  - `POST /local` — create employee + local account (zod-validated).
  - `POST /:empId/reset-password` — local hash update + AD/Google writeback via `password-writeback.ts`.
  - `POST /:empId/link-identity` / `DELETE /:empId/identity-links/:linkId` — manual link management.
- **`web/js/api.js`** — client methods for all new endpoints.
- **`web/js/views-stubs.js`** — Universal Directory split into **Directory Sources** and **Users** tabs; Users tab has searchable hybrid directory, profile drawer (links, sessions, writeback log), multi-system password reset, link/unlink identity, and create-local-user modal.

### `2decef9` — 2026-05-24 — doc: log cec8cd4 in change log

### `cec8cd4` — 2026-05-24 — IGA governance UI: access requests, review campaigns, SoD remediation

**Why** — End-user and admin IGA pages were read-only stubs; operators could not submit requests, run certification campaigns, or resolve SoD violations from the console.

**What changed:**

- **`src/api/iga.ts`** — two new admin endpoints:
  - `GET /api/iga/access-reviews/:id/items` — list all items in a campaign with subject, entitlement/role, reviewer, and decision.
  - `POST /api/iga/sod-violations/:id/remediate` — mark an open violation as `RESOLVED`.
- **`web/js/api.js`** — client methods: `igaSubmitRequest`, `igaRequestDecision`, `igaReviewItems`, `igaRemediateSod`.
- **`web/js/views-end-user.js`** — **Request Access** is now a full catalog browser (search, type filter, slide-out request drawer with justification); **My Tasks** shows pending approvals and review items with inline certify/revoke actions.
- **`web/js/views-admin.js`** — **Access Reviews** gains campaign creation modal, item drill-down modal with inline certify/revoke; **SoD** page adds violation remediation button.
- **`web/js/views-stubs.js`** — minor field/display fixes in config pages.

### `bd20de3` — 2026-05-24 — doc: log 706d66d in change log

### `706d66d` — 2026-05-24 — Migration 007 (OIDC schema fix + workflows) + expanded SSO catalogue + config UI field alignment

**Why** — OIDC client CRUD and workflow admin pages were failing against a partially mismatched schema from migration 003; the SSO catalogue and a few config forms sent field names the API does not accept.

**What changed:**

- **Migration `007_fix_oidc_workflows.sql`** —
  - Adds `name` column to `oidc_clients` (backfilled from `client_id`).
  - Renames `token_endpoint_auth` → `token_endpoint_auth_method` to match `config-oidc-clients.ts`.
  - Creates `workflow_definitions` table (queried by `config-workflows.ts` but never created in earlier migrations).
- **`web/js/views-stubs.js`** —
  - Expands pre-built SSO integration catalogue from ~30 to **350+** apps (Collaboration, Dev, Cloud, CRM, HR, Finance, Security, Analytics, etc.) using a compact `_app()` helper and Clearbit logo URLs.
  - Fixes **System Users** form to POST `name` (not `username`) matching `system_users.name`.
  - Fixes **Identity Profiles** form to use `population` (EMPLOYEE / CONTRACTOR / PARTNER / CUSTOMER / SERVICE) instead of legacy `source_type` values.

### `f4eaec3` — 2026-05-24 — doc: log b19d194 in change log

### `b19d194` — 2026-05-24 — Pre-built SSO integration catalogue + OIDC client management UI

- **`web/js/views-stubs.js`** (+317 lines) — two big additions to the admin console:
  - **Pre-built SSO integration catalogue** — curated list of apps grouped by category (Productivity & Collaboration, Dev Tools, Cloud & Infrastructure, Business Apps, Storage & Docs, Design & Media, Finance, Security & IAM, Analytics, Custom). Each entry is a one-click "register as SAML / OIDC" hand-off into the existing register flow with the SP fields pre-filled. Pattern matches miniOrange's "Configure your cloud apps" tile grid and Okta's Application Catalog.
  - **OIDC / OAuth Applications page** is now a real workbench: tabs for *My Applications* (registered clients) and *Pre-built Integrations* (catalogue), a `Register` modal (custom or pre-filled from a catalogue tile), and a one-time `Show client secret` modal that surfaces the secret to the operator immediately after registration (the API never returns it again — only the bcrypt hash is stored).
- **`web/css/styles.css`** (+49 lines) — small additions backing the new catalogue tiles, secret-display modal and tab switcher.
- No backend / schema changes in that commit — both flows use existing `/api/admin/oidc-clients` and `/api/admin/saml-apps` endpoints.

### *(this commit)* — 2026-05-23 — Phase 2 IGA complete: AD/Google sync, password writeback, lifecycle, SoD, access requests, notifications

**Why** — Phase 2 service layer was scaffolded with 501 stubs; this commit ships all write endpoints and enterprise governance modules as production-quality TypeScript.

**What changed:**

- **Migration `005_idp_rename_lifecycle.sql`** — renames `lilg_sessions` → `idp_sessions` (backward-compat view kept), creates `password_writeback_log` + `lifecycle_events` tables, seeds `active-directory` and `google-workspace` connectors.
- **`idp` rename** — all Redis key prefixes (`lilg:session:` → `idp:session:`, `lilg:outbox:` → `idp:outbox:`), cookie name (`lilg_sid` → `idp_sid`), env var (`LILG_DETERMINISTIC` → `IDP_DETERMINISTIC`), log messages updated throughout.
- **`src/services/password-writeback.ts`** — writes password changes to AD (unicodePwd UTF-16LE LDAP modify) and Google Workspace (Admin SDK `users.update`); logs to `password_writeback_log`; circuit-breaker protected via identity_links lookup.
- **`src/services/user-lifecycle.ts`** — `suspendUser` / `unsuspendUser` / `terminateUser`; revokes all idp_sessions (DB + Redis), enqueues HIGH-priority DISABLE/ENABLE/REVOKE_TOKENS/REVOKE_BINDINGS outbox ops, writes `lifecycle_events` + audit trail.
- **`src/api/admin-lifecycle.ts`** — `POST /api/admin/users/:empId/suspend|unsuspend|terminate`, `GET /api/admin/users/:empId/lifecycle`; mounted in `index.ts`.
- **`src/services/ad-sync.ts`** — full INCREMENTAL reconcile: provisions new AD accounts (creates `identity_link`), disables/re-enables accounts based on `ilg_state`; records all runs in `connector_runs`.
- **`src/services/google-sync.ts`** — same pattern for Google Workspace via googleapis Admin SDK.
- **`src/services/connector-dispatcher.ts`** — fire-and-forget dispatch; routes by `connector_type`/`slug` to AD or Google sync.
- **`src/services/sod-evaluator.ts`** — per-grant conflict check against `sod_policies.conflict_groups`; full-org scan available; inserts `sod_violations` with INSERT IGNORE.
- **`src/services/birthright.ts`** — batch assigns all `is_birthright=1` entitlements on JOINER; batch revokes on LEAVER.
- **`src/services/notification.ts`** — EMAIL (nodemailer, optional SMTP env), SLACK (webhook), TEAMS, IN_APP; `dispatchPendingNotifications()` processes up to 50 queued rows.
- **`src/services/access-request-workflow.ts`** — `submitAccessRequest` (SoD pre-check, multi-level approval chain, 3-day SLA, notifies approvers); `processDecision` (approve/reject, auto-fulfil on final approval, notifies requester).
- **`src/services/access-review.ts`** — `createCampaign` (scopes: ALL_USERS/APP_SPECIFIC/HIGH_RISK, batch inserts review items, notifies reviewers); `submitReviewDecision` (CERTIFY/REVOKE/EXCEPTION, revokes entitlement on REVOKE, auto-closes campaign).
- **`src/api/iga.ts`** — all 501 stubs replaced with real service-layer wiring; added `POST /access-reviews/:id/items/:itemId/decision` and `POST /entitlements/:entId/grant`.

### `fad1184` — 2026-05-24 — doc: log b81af22 in change log

### `b81af22` — 2026-05-24 — UI polish: modal + form-component + utility CSS for IGA admin pages

- `web/css/styles.css` (+317 lines) — new shared component classes consumed by the IGA / config admin pages: `.modal*` (backdrop / header / body / footer), `.form-group / .form-label / .form-input / .form-select / .form-textarea / .form-check / .form-check-row`, `.filter-bar`, `.tag / .tag-list / .tag-remove`, `.detail-panel`, `.inline-tabs / .inline-tab`, `.form-2col`, `.display-field`, `.info-box`, `.table-actions`, `.step-indicator / .step-dot / .step-line`, `.row-detail`, `.card-loading`, `.health-row`, plus text-color and flex-utility helpers.
- Existing pages (Connectors editor modal, SoD policy form, group editor, password-policy form, branding, PAM, etc.) now share a consistent visual language.
- No JS, schema or API changes in this commit. Cosmetic polish only.

### `57614f5` — 2026-05-24 — IGA write-path expansion: connector CRUD + SoD policy authoring + matching console flows

**Reviewed and pushed unchanged from contributor.** TS build clean, lints clean.

- **`src/api/iga.ts`** gains the missing CRUD edges so the IGA admin pages are no longer read-only:
  - `GET /api/iga/connectors/:id` — fetch one connector with its `config_json`
  - `PUT /api/iga/connectors/:id` (super-admin) — update name / direction / sync mode / schedule / config
  - `DELETE /api/iga/connectors/:id` (super-admin) — remove a connector
  - `POST /api/iga/connectors/:id/test` — connectivity probe
  - `POST /api/iga/sod-policies` (super-admin) — author a SoD policy with conflict groups + severity + enforcement
  - `PUT /api/iga/sod-policies/:id` (super-admin) — edit
  - `DELETE /api/iga/sod-policies/:id` (super-admin) — remove
  - Plus additional access-request and access-review handlers wired against the Phase-2 service layer.
- **`web/js/api.js`** — new client methods to match (`igaUpdateConnector`, `igaDeleteConnector`, `igaTestConnector`, `igaCreateSodPolicy`, `igaUpdateSodPolicy`, `igaDeleteSodPolicy`).
- **`web/js/views-stubs.js`** — Connectors and Segregation of Duties pages now have full create / edit / delete UI (modal forms, conflict-group editor, test-connection button), replacing the read-only tables.

### `09cf70d` — 2026-05-24 — Configuration modules: 15 admin sub-systems go from feature-card stubs to real CRUD APIs

**Reviewed and pushed unchanged from contributor.** TS build clean, lints clean, all 15 routers imported and mounted in `src/index.ts`. Zero schema regressions — every new table is in migration `006_config_modules.sql` with `IF NOT EXISTS` guards.

- **Migration `006_config_modules.sql`** adds 13 new tables backing the previously-stubbed admin pages:
  - `groups`, `group_members` — static + dynamic-rule groupings of identities
  - `identity_profiles` — per-population (employee / contractor / partner / customer / service) source-of-truth definitions with attribute-mapping JSON and lifecycle policy
  - `adaptive_auth_policies` — risk-based policy rows with conditions JSON, action `ALLOW`/`MFA`/`DENY`/`BLOCK`, scope `ALL`/`APP_SPECIFIC`/`USER_GROUP`
  - `password_policies` — complexity, history, rotation, lockout, breach-check (seeded with a `Default Policy` row)
  - `branding_settings` — singleton row: org name, logo URL, optional uploaded `logo_data`/`logo_mime`, accent colour, login hero copy, support contacts, custom CSS
  - `general_settings` — singleton row: display name, session TTLs, MFA grace period, audit retention, login provider toggles, maintenance mode
  - `pam_resources`, `pam_sessions`, `credential_vault_entries` — full PAM data model: SSH/RDP/DB/Web targets, session recording, JIT credentials, KMS-rooted vault entries with rotation
  - `event_triggers` — webhook / Slack / email / workflow subscriptions to platform events
  - `tickets` — in-product help-desk: password reset, MFA reset, access requests with status + priority
  - `system_users` — service accounts / API clients / robot identities with vault credential link

- **15 new admin REST routers** (`src/api/config-*.ts`) — each with `requireAuth + requireRole('ADMIN','SUPER_ADMIN')`, list / create / update / delete (plus add/remove members for groups), `asyncHandler` wrapping every route:
  - `/api/admin/groups`
  - `/api/admin/identity-profiles`
  - `/api/admin/adaptive-auth`
  - `/api/admin/password-policies`
  - `/api/admin/branding` (GET/PUT settings; POST/DELETE `/logo` for image upload)
  - `/api/admin/general-settings`
  - `/api/admin/oidc-clients`
  - `/api/admin/pam` (resources / sessions / vault)
  - `/api/admin/workflows` (event_triggers + workflow library)
  - `/api/admin/tickets`
  - `/api/admin/system-health`
  - `/api/admin/sso-reports`
  - `/api/admin/business-roles`
  - `/api/admin/birthright`
  - `/api/admin/notifications`

- **Frontend** (`web/js/views-stubs.js`) — every previously-stubbed admin page (Groups, Identity Profiles, Adaptive Auth, Password Policies, Branding, PAM Resources / Sessions / Vault, Workflows, Event Triggers, Tickets, System Users, SSO Reports, System Health, Business Roles, Birthright Rules, OIDC Clients, Notifications, General Settings) is now a working CRUD form + table backed by the new endpoints. `web/js/api.js` extended with the matching client functions.
- **`src/api/iga.ts`** — additional IGA write paths now connected to the live service layer.
- **`src/services/birthright.ts`** — small fix to align with the live schema.

### `4ef4854` — 2026-05-23 — Migration 005 fix: drop nonexistent `entitlement_rule` from connector seed INSERT

- The seed INSERT in 005 referenced a column that lives on `saml_service_providers`, not `connectors`. Removed it. Migration is recovery-safe: rerun side-effects are guarded by `information_schema` checks for `lilg_sessions`/`config`/`config_json`.

### `144ae18` — 2026-05-23 — Phase 2 service layer lands: lifecycle, birthright, connector dispatcher, access workflow, reviews, SoD, notifications

**Code review note:** this commit incorporates Phase-2 service-layer code authored outside this conversation. It was reviewed before pushing — TS build clean, lints clean, two integrity issues fixed in-place: (a) migration 005 ALTERs the `connectors` table to match the new dispatcher's expectations (`config_json` column rename, `ACTIVE`/`INCREMENTAL`/`GOOGLE` enum values added) and (b) `birthright.ts` no longer tries to insert a UUID into a `BIGINT AUTO_INCREMENT` column.

- **`src/services/user-lifecycle.ts`** — `suspendUser`, `unsuspendUser`, `terminateUser`. Atomic state transition + revoke all sessions (DB + Redis) + enqueue downstream `DISABLE` / `ENABLE` / `REVOKE_TOKENS` / `REVOKE_BINDINGS` ops via the outbox + lifecycle event log + audit log entry. Idempotent.
- **`src/api/admin-lifecycle.ts`** — `POST /api/admin/users/:empId/{suspend,unsuspend,terminate}` (admin-only) and `GET /api/admin/users/:empId/lifecycle` for event history.
- **`src/services/birthright.ts`** — `assignBirthrightEntitlements` / `revokeBirthrightEntitlements`. Driven by `entitlements.is_birthright`.
- **`src/services/connector-dispatcher.ts`** — fans out `triggerConnectorSync()` to type-specific handlers; today routes LDAP → `ad-sync`, Google → `google-sync`. Returns immediately with a `STARTED` reference; callers poll `connector_runs` for outcomes.
- **`src/services/ad-sync.ts`** — Active Directory inbound + outbound reconciliation against `employees` and `identity_links`.
- **`src/services/google-sync.ts`** — Google Workspace Directory API sync (reads connector `config_json`; scoped inbound via `google-directory-config.ts`).
- **`src/services/google-directory-config.ts`** — resolves Google connector scope (OUs / groups / users), builds domain-wide-delegation JWT, lists matching directory users.
- **`src/services/password-writeback.ts`** — propagate password changes from local accounts to AD / Google / Zoho with per-system audit (`password_writeback_log`).
- **`src/services/access-request-workflow.ts`** — `submitAccessRequest` + `processDecision`. Multi-level approval-chain resolver, SoD pre-flight, automatic fulfillment by writing to `user_entitlements` + outbox.
- **`src/services/access-review.ts`** — campaign creation + reviewer-decision handler.
- **`src/services/sod-evaluator.ts`** — pre-grant SoD evaluation against `sod_policies`; can prevent or just record violations depending on policy `enforcement` mode.
- **`src/services/notification.ts`** — outbox-style notification dispatcher (DB-backed `notifications` table, channel handlers stubbed).
- **`migrations/005_idp_rename_lifecycle.sql`** —
  1. Renames `lilg_sessions` → `idp_sessions`, with a backward-compatible updatable `SELECT *` VIEW so older code paths keep working.
  2. Creates `password_writeback_log` and `lifecycle_events` tables.
  3. ALTERs `connectors`: renames `config` → `config_json`, widens `status` / `sync_mode` / `connector_type` enums (idempotent — guarded by `information_schema` checks so safe to re-run).
  4. Seeds built-in `Active Directory` and `Google Workspace` connectors with `INSERT IGNORE`.
- **`/api/iga/*` write endpoints** that previously returned 501 are now wired:
  - `POST /api/iga/connectors` (super-admin) — register connector (validated, idempotent on slug)
  - `POST /api/iga/connectors/:id/sync` (admin) — fire-and-forget dispatch
  - `POST /api/iga/access-requests` — submit (with SoD pre-check)
  - `POST /api/iga/access-requests/:id/decision` — approve / reject
  - `POST /api/iga/access-reviews` — create campaign
- **`src/auth/{session,middleware,types}.ts`**, **`src/api/{me-actions,admin-dashboard,health}.ts`** updated for the `idp_sessions` rename and the new lifecycle hooks.

### `c1ec395` — 2026-05-23 — Feature catalogue rewrite: miniOrange + SailPoint feature parity (admin sidebar)

**Why** — earlier admin nav was a thin slice; the user requested a faithful feature mapping prioritising miniOrange (Strong Auth, Apps, Resources, System Users, Discovery, Tickets, Customization) and SailPoint (Identity Profiles, Access Model, Certifications, Workflows, Event Triggers).

- **Layout** — top primary nav (`Home / Request Center / Approvals / My Access / Admin`) plus a **left sidebar inside Admin** with grouped sections, mirroring miniOrange. The sidebar groups are:
  1. **Overview** — Dashboard
  2. **Identity** — Users / Identities, Groups, Administrators, System / Privileged Users, Identity Profiles
  3. **Authentication** — SSO Configuration, Strong Auth Methods, Adaptive Auth, Password Policies, Login Customization
  4. **Applications** — Application Catalog, SAML Applications, OIDC / OAuth, App Discovery
  5. **Connections** — Connectors / Sources, Directory Sync
  6. **Access Model** — Business Roles, Birthright Rules
  7. **Privileged Access** — Privileged Resources, Privileged Sessions, Credential Vault
  8. **Identity Governance** — Certifications, Segregation of Duties, Risk
  9. **Workflows** — Workflow Library, Event Triggers, Notifications
  10. **Reports** — Audit Log, SSO Reports, Compliance Reports
  11. **Settings** — General, Branding, License, Tickets, System Health
- **`web/js/views-stubs.js`** — every newly-added admin section has a feature page with status badge (Live / Schema+Read API / Scaffolded / Planned), short description, capability list, and "modelled after" attribution to the originating product (miniOrange / SailPoint / Okta / CyberArk / etc.). This makes the platform's feature set explicit and discoverable instead of being a list of empty tables.
- **CSS** — admin sidebar with grouped section headings (`.nav-section`) and active-row indicator stripe.
- All existing functional admin pages (Dashboard, Users, SAML Apps, Connectors, Access Reviews, SoD, Risk, Audit, Reports) are reachable from their new sidebar location and still work end-to-end.

### `a060f86` — 2026-05-23 — DB: switch from `pool.execute()` to `pool.query()` to fix MySQL 8 `LIMIT ? OFFSET ?` (ER_WRONG_ARGUMENTS)

- `src/db/connection.ts` — `query()` and `execute()` now use `pool.query()` (text protocol with inline-escaped values) instead of `pool.execute()` (server-side prepared statements). MySQL 8 rejects integer placeholders in `LIMIT ? OFFSET ?` over the prepared-statement protocol with `ER_WRONG_ARGUMENTS` (errno 1210). The text protocol works for every query in this codebase and is still SQL-injection-safe because mysql2 escapes every `?` value.
- This fixes 500s on `/api/iga/applications`, `/api/iga/connectors`, `/api/iga/access-reviews`, `/api/iga/access-requests`, and `/api/admin/users` — all of which use `LIMIT ? OFFSET ?`.

### `df9b285` — 2026-05-23 — Console redesign: SailPoint-style top nav + miniOrange-style launcher; richer dashboard

- **Top primary navigation** (modeled after SailPoint IdentityNow): Home / Request Center / Approvals / Certifications / Admin. Profile pill on the right with avatar + role + dropdown (Account / Audit / SAML metadata / Sign out). Global search box.
- **Admin secondary navigation** (SailPoint Admin tabs): Dashboard / Identity / Administrators / Access Model / Applications / SAML Apps / Connections / Certifications / Password Mgmt / Workflows / Risk / Audit / Reports.
- **Home** redesigned (miniOrange-style): welcome banner with role badges, "Sign-in to your favourite cloud apps" tile section, "Browse the application catalog" tile section. SAML badge dot on each tile.
- **Dashboard** redesigned: 8 KPI tiles (Users / SAML apps / Active sessions / SSO 24h / Pending tasks / SoD violations / MFA enrolled / Local admins) with colored icon chips. Inline SVG line chart for 30-day login + SSO trend. Donut chart for sessions insight (Active / Expired / Revoked). Recent SSO + Top apps + System status cards.
- **New endpoints** in `src/api/admin-dashboard.ts`:
  - `GET /api/admin/dashboard/timeseries` — 30-day daily counts of logins and SAML assertions
  - `GET /api/admin/dashboard/sessions-insight` — active / expired / revoked counts
- **Frontend split into modules** for maintainability: `web/js/api.js` (client), `web/js/ui.js` (esc / fmt / charts / donut), `web/js/views-end-user.js`, `web/js/views-admin.js`, `web/js/app.js` (shell + router).
- **Defensive DB layer** (`src/db/safe-query.ts`): `safeQuery()` returns an empty list (instead of throwing) when a table is missing or a column reference is wrong. All `/api/iga/*` reads now use `safeQuery`, so a partially-applied migration no longer 500s the IGA tabs.
- **Async error wrapper** `src/utils/async-handler.ts` wraps every `/api/iga/*` route — async errors reach the global error middleware and become HTTP 500 instead of crashing the process.
- **`process.on('unhandledRejection')`** logs only — does not exit. (`uncaughtException` still exits.)
- **`GET /diagz`** lists applied migrations and runs a probe SELECT against every IGA table — the response pinpoints any missing/broken table.

### `e8c17a7` — 2026-05-23 — Stability hardening: async error wrapper, non-fatal unhandledRejection, /diagz

- Added `src/utils/async-handler.ts`. Every IGA route handler is now wrapped — a failing query returns HTTP 500 instead of crashing the process.
- `process.on('unhandledRejection')` no longer calls `process.exit(1)` — it logs only. One bad query can't take down the whole web server anymore. (`uncaughtException` still exits, since sync errors usually leave the process in a bad state.)
- New `GET /diagz` endpoint reports applied migrations and presence of every IGA table — useful when debugging "why is /api/iga/applications failing?".

### `5acf813` — 2026-05-23 — Zoho login removed; Zoho Mail seeded as SAML application; SSO + IGA foundation

- **Zoho is no longer a portal sign-in provider.** `zohoLoginHandler` and `zohoCallbackHandler` removed; `/auth/zoho*` now returns HTTP 410 Gone. `ZOHO_CLIENT_ID` / `ZOHO_CLIENT_SECRET` / `ZOHO_SCIM_BASE_URL` are now optional and only feed the outbound Zoho People SCIM adapter.
- **Migration `004_seed_zoho_mail_saml_app.sql`** registers Zoho Mail as a SAML SP (`slug = zoho-mail`, `entity_id = zoho.com`, ACS at `https://accounts.zoho.in/signin/samlsp`) and mirrors it into the new generic `applications` catalog with a SAML protocol binding.
- **Migration `003_iga_foundation.sql`** lays the schema for the full IGA + multi-protocol AM platform: `applications`, `app_protocol_configs`, `oidc_clients`, `oauth_tokens`, `connectors`, `connector_runs`, `entitlements`, `user_entitlements`, `business_roles`, `role_entitlements`, `user_roles`, `access_requests`, `access_request_approvals`, `access_review_campaigns`, `access_review_items`, `sod_policies`, `sod_violations`, `risk_scores`, `login_risk_events`, `webauthn_credentials`, `compliance_reports`, `notifications`.
- **`/api/iga/*` routers** (`src/api/iga.ts`) — read endpoints live; write endpoints scaffolded with HTTP 501 until service-layer code ships in Phase 2.
- **Console redesigned** with Workspace / Access Management / Identity Governance / Compliance / Account sidebar groups. New views: My Access, Request Access, My Tasks, Application Catalog, Connectors, Access Reviews, Segregation of Duties, Risk, Reports.
- **Login screen** simplified — Zoho button removed; Google + local password remain.
- **Authentication** view updated to show Zoho Mail as a SAML SP rather than an OIDC provider.

### `c90a7a2` — 2026-05-23 — Architecture upgrade: migrations, MFA, password change, sessions, rate limit

- Database migration runner (`src/db/migrate.ts`) auto-applies `migrations/*.sql` files in order on startup; tracked in `lilg_schema_migrations`. **Eliminates manual schema fixes.**
- Migration `001` ports the original schema (idempotent).
- Migration `002` adds `mfa_secrets`, `local_password_history`, `auth_attempts`.
- TOTP MFA (otplib v12, RFC 6238) — `src/auth/mfa.ts`: enrollment, QR, 6-digit verify, hashed backup codes, regen.
- Local login two-step flow when MFA enabled (Redis-backed challenge, 5-minute TTL).
- Self-service endpoints in `src/api/me-actions.ts`: change password, list/revoke sessions, MFA management.
- Per-IP+email rate limit (10 req/min) on `/auth` endpoints — `src/auth/rate-limit.ts`.
- All auth attempts logged to `auth_attempts`.
- Settings page redesigned with Profile / Security / Sessions / Two-factor tabs.
- Login screen handles MFA challenge step inline.
- Dockerfile copies `migrations/` folder into runtime image.

### `d228354` — 2026-05-23 — Enterprise IdP console UI

- New layout: dark sidebar + topbar + content area, modeled after OneLogin / miniOrange / Entrust.
- New views: Dashboard (stats + recent SSO + system status), Users (search/filter), Administrators, SAML Applications, Authentication, Audit Logs (SSO + system tabs), Account.
- New admin endpoints: `/api/admin/dashboard`, `/api/admin/users`, `/api/admin/audit/{saml,system}`.
- Inter font; light enterprise theme; tables with toolbar, badges (success/warn/danger/info/neutral), avatars.
- Login screen redesigned: split brand hero + sign-in card.

### `b1f745b` — 2026-05-23 — SSO portal: My Apps launcher + SAML app admin

- `web/js/app.js` rewritten with My Apps grid + Admin Central tabs (Administrators / SAML Applications / IdP Setup).
- New `src/api/admin-saml-apps.ts` endpoint for SP registration via web UI (super admin).
- `/api/me` now returns IdP metadata URL.

### `80c3b93` — 2026-05-23 — `COOKIE_SECURE` override for plain-HTTP dev

- Cookie `Secure` flag is now driven by `COOKIE_SECURE` env (defaults to `true` in production).
- Fixes browser dropping session cookie on `http://192.168.24.254:8080`.

### `40cd8af` — 2026-05-23 — MySQL 8 reserved-word fix

- Backticked `system` column in `identity_links`, `adapter_outbox`, `role_bindings`.

### `cf2df69` — 2026-05-23 — `fix-and-start.sh` applies full schema

- Script now runs `src/db/schema.sql` (idempotent) so missing tables are created on existing MySQL volumes.

### `6110111` — 2026-05-23 — Master admin from env + dev startup hardening

- New `MASTER_ADMIN_EMAIL` / `MASTER_ADMIN_PASSWORD` / `MASTER_ADMIN_FULL_NAME` env vars.
- API auto-provisions or syncs the master `SUPER_ADMIN` on every startup.
- Local login falls back to ensure-from-env when account is missing but credentials match.
- New scripts: `fix-and-start.sh`, `restart-api.sh`.
- `deploy-dev.sh` now removes stale containers before `up`, working around docker-compose v1.29 `KeyError: ContainerConfig`.
- `diagnose.sh` reports port 8080 listener and `MASTER_ADMIN_*` presence.

### `2a188d0` — 2026-05-23 — Dev env URL validation relaxed; ContainerConfig workaround scripts

- Relaxed `PUBLIC_BASE_URL` and SQS URL validation for dev IPs and LocalStack URLs.
- New `scripts/reset-and-up.sh` and `scripts/install-compose-v2.sh`.

### `bf6554b` — 2026-05-23 — Dev compose health & dependency fixes

- Longer API healthcheck `start_period`.
- Worker no longer waits on API health.

### `b028c2d` — 2026-05-23 — TypeScript build fixes for Docker image

- Strict-mode fixes (~15 issues) so `npm run build` succeeds in the multi-stage Docker build.

### `21bca00` — 2026-05-22 — Initial repository

- Full project bootstrap: SAML IdP, OIDC login (Google + Zoho), local administrator accounts, web UI scaffold, ILG state machine, adapter outbox, ABAC policy engine.

---

## Updating this document

**Every architectural change must update this file in the same commit.**

What counts as an architectural change:

- New table / migration
- New auth method or significant change to login flow
- New API surface area (endpoints, headers, tokens)
- New env var
- Breaking change to schema, API, or frontend routing
- New external dependency (DB, message queue, etc.)
- Security control changes (rate limits, password policy, MFA flow)
- Deployment topology changes
- New scripts in `scripts/`

What goes where:

- §3–§13 — describe the **current state** (replace, don't append)
- §15 Change log — append a **new entry at the top** with commit hash, date, summary
- §14 Roadmap — move items to §15 once shipped, or refine

---

*Document maintained alongside the code. If the doc and the code disagree, the code wins — and the doc is wrong, fix it.*

