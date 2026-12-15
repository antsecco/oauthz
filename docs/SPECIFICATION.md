# oauthz — Requirements Specification (EARS)

Status: living document, tracks the code on this branch.
Scope: the oauthz server (`crates/server`) and its libraries.

## 0. How to read this document

### 0.1 EARS patterns

Every requirement uses one of the five EARS (Easy Approach to
Requirements Syntax) patterns. The keyword marks the pattern:

| Pattern | Template |
|---|---|
| Ubiquitous | The `<system>` shall `<response>`. |
| Event-driven | **When** `<trigger>`, the `<system>` shall `<response>`. |
| State-driven | **While** `<state>`, the `<system>` shall `<response>`. |
| Unwanted behaviour | **If** `<unwanted condition>`, **then** the `<system>` shall `<response>`. |
| Optional feature | **Where** `<feature is present>`, the `<system>` shall `<response>`. |

Complex requirements combine the keywords in the fixed order
**Where → While → When → If/then**.

"The system" means the oauthz server unless a requirement names a
component.

### 0.2 Identifiers, status and verification

- Requirement ids are `REQ-<AREA>-<NNN>`. Combination requirements, where
  flows interact, are `REQ-CMB-<NN>-<n>`.
- Every requirement is implemented; none is planned (§28).
- **Verification** names what checks the requirement:
  - **K:** a Kani proof harness (`crate::module::proofs::name`). Run with
    `cargo kani -p <crate>`. A harness proves the property for *all*
    inputs within its stated bounds.
  - **T:** a test (`file::test_name`).
  - **R:** code review only, with the place in the code.
- The traceability matrices in §27 list every harness and integration
  test against the requirements it covers.

Unless a section header says otherwise, every requirement in it is
*Implemented*.

### 0.3 Glossary

| Term | Meaning |
|---|---|
| zid | Entity identifier `zid:<region>:<kind>:<26 Crockford base32 chars>` |
| Tenant | Top-level isolation boundary that contains orgs, users, apps, keys and audit |
| Default tenant | The tenant served on the canonical public URL, bootstrapped on first start |
| Base domain | Host of `OAUTHZ_PUBLIC_URL` |
| Org | Organization; nestable inside a tenant |
| Principal | A user or a service account (SA) |
| PAT | Personal access token: `oaz_pat_` followed by 43 base64url characters |
| AuditedTx | Database transaction that must record at least one audit event before it can commit |
| Flow | Interactive login started by `/oauth/authorize` |
| Session | Browser sign-in session (cookie `__Host-oauthz_session` on https, `oauthz_session` on http) |
| Family | The chain of refresh tokens produced by rotating one grant |

---

# Part A — Requirements per flow

## 1. Global requirements

| Id | Requirement | Verification |
|---|---|---|
| REQ-GEN-001 | The system shall identify every persistent entity by a zid whose region is the value fixed at process start. | T: `zid::tests::roundtrip`, `kinds_roundtrip`, `zid::tests::accessors_and_debug` |
| REQ-GEN-002 | The system shall encode each 128-bit id as exactly 26 lowercase Crockford base32 characters, and decoding shall return the original id. | K: `oauthz_zid::proofs::alphabet_bijection` + `digits_roundtrip` (compositional) |
| REQ-GEN-003 | The system shall accept exactly one textual form per id. Any accepted id text shall equal the encoding of its value, so two distinct strings never denote the same entity. | K: `oauthz_zid::proofs::alphabet_bijection` + `digits_canonical` |
| REQ-GEN-004 | **If** a region is not 1–16 characters of `[a-z0-9-]`, **then** the system shall refuse to start. | K: `oauthz_zid::proofs::region_validation`; T: `zid::tests::rejects_malformed` |
| REQ-GEN-005 | **If** a zid of one kind is presented where another kind is expected, **then** the system shall reject it. | T: `zid::tests::typed_rejects_wrong_kind` |
| REQ-GEN-006 | The system shall store secrets only as SHA-256 hashes, or seal them with AES-256-GCM under `OAUTHZ_MASTER_KEY` with a per-record context. Secrets include PATs, client secrets, refresh tokens, session tokens, codes, flow bindings, webhook signing keys and private signing keys. | R: `domain::token`, `domain::crypto`; T: `crypto::tests::seal_open` |
| REQ-GEN-007 | The system shall return a plaintext secret exactly once, in the response that creates it, and shall never write it to logs. | R: `api::principals`, `api::projects`, `bootstrap` |
| REQ-GEN-008 | **If** a request fails with a server-side error, **then** the system shall log the details and return a generic RFC 9457 problem without internal details. | R: `server::error` |
| REQ-GEN-009 | The system shall compare secrets and codes in constant time. | K: `logic::pkce::proofs::ct_eq_is_equality` (functional correctness); R: `subtle` use |
| REQ-GEN-010 | The system shall classify an opaque secret's kind only when it has the expected prefix and exactly 43 base64url body characters. | K: `logic::secret::proofs::classification_is_exact` |

## 2. Tenancy and host routing (TEN)

| Id | Requirement | Verification |
|---|---|---|
| REQ-TEN-001 | The system shall resolve every request's `Host` to exactly one tenant, and optionally one org, in this order: a verified custom domain; then `{tenant}.{base}`; then `{org}.{tenant}.{base}` (root orgs only); otherwise the default tenant. | T: `http::host_routing_discovery_and_branding` |
| REQ-TEN-002 | **When** a host equals the base domain, the system shall classify it as the base host. | K: `logic::host::proofs::classification_reconstructs_host` |
| REQ-TEN-003 | **When** a host is classified as `{tenant}.{base}` or `{org}.{tenant}.{base}`, every label shall be non-empty and dot-free, and joining the labels and the base with dots shall reproduce the host exactly. | K: `logic::host::proofs::classification_reconstructs_host` |
| REQ-TEN-004 | **If** a host merely ends with the base domain's text (e.g. `evilauth.example.com`), or has empty or extra labels, **then** the system shall not attribute it to a tenant or org by slug. | K: `logic::host::proofs::classification_reconstructs_host`; T: `logic::host::tests::classes` |
| REQ-TEN-005 | The system shall derive the issuer only from the matched host. **If** the host matches nothing, **then** the system shall use the canonical public URL as issuer and never a value built from the request header. | T: `http::host_routing_discovery_and_branding` |
| REQ-TEN-006 | **If** a credential (PAT, session, code, refresh token or access token) belonging to one tenant is presented on another tenant's host, **then** the system shall reject it. | T: `http::management_audit_and_actions`, `http::oauth_authorization_code_flow_end_to_end`; R: tenant-scoped queries in `store::oauth` |
| REQ-TEN-007 | **When** a host resolves to an org, the system shall serve that org's effective branding: defaults, then tenant, then each org from root to leaf. | T: `http::host_routing_discovery_and_branding`, `branding::tests::layering` |
| REQ-TEN-008 | A tenant's email, SMS and CAPTCHA provider configurations shall be stored sealed and shown with every secret replaced by `"***"`; a secret sent back as `"***"` shall keep its stored value. Email and SMS providers shall accept a test message, and removing a provider that is not configured shall answer 404. | T: `tenant::providers_keep_secrets_send_and_go` |
| REQ-TEN-009 | An email provider may be a well-known service's HTTP API configured with its key and sender: SendGrid, Mailgun (US or EU), Postmark (with a message stream), Amazon SES (API v2, AWS Signature Version 4, optional configuration set), Resend, Brevo (alias `sendinblue`), SparkPost (US or EU), Mailjet and Mailchimp Transactional (`mandrill`, alias `mailchimp`). Each shall post to the service's endpoint (or `api_base`) in its format, with the sender's display name where the service takes one; the URL shall pass the outbound address check; an SES region or Mailgun domain that is not a DNS name shall be refused on save; a refusal by the service shall be a delivery failure carrying the service's explanation; their secrets (`api_key`, `server_token`, `secret_key`, `secret_access_key`) shall be shown as `"***"`. | T: `tenant::providers_that_cannot_send`, unit `sender::api::tests` |

## 3. Super-admin tenant provisioning (SYS)

| Id | Requirement | Verification |
|---|---|---|
| REQ-SYS-001 | **When** the system starts without a platform super admin, it shall require `OAUTHZ_BOOTSTRAP_ADMIN_EMAIL` and `OAUTHZ_BOOTSTRAP_ADMIN_PASSWORD`, create that human user in the default tenant, and grant platform super-admin and tenant-admin access. It shall store only the Argon2id password hash, create a random PAT for the user, and write it to `OAUTHZ_BOOTSTRAP_PAT_FILE` with mode 0600. It shall do nothing once any super admin exists. | T: `tenant::bootstrap_on_restart_and_failure`, `tenant::default_tenant_is_created_with_its_event_or_not_at_all` |
| REQ-SYS-002 | **If** several instances start at once, **then** the system shall bootstrap exactly once (advisory lock). | R: `bootstrap::ensure_super_admin`; T: `tenant::a_concurrent_first_start_adopts_the_default_tenant` |
| REQ-SYS-003 | The system shall create tenants only for super admins: principals of the default tenant with `system:platform#super_admin`, calling through the default tenant with an unscoped token. | T: `http::management_audit_and_actions` |
| REQ-SYS-004 | **When** a tenant is created, the system shall record `tenant.created` both in the super admin's tenant and in the new tenant. | R: `store::tenants::create` |
| REQ-SYS-005 | **If** a tenant slug is not 1–63 characters of `[a-z0-9-]`, or starts or ends with `-`, **then** the system shall reject it. | R: `store::tenants::validate_slug` |
| REQ-SYS-006 | Deleting a tenant shall need a super admin and `?confirm=<tenant slug>`. | T: `principals::tenants_and_projects_go_away` |

## 4. Organizations (ORG)

| Id | Requirement | Verification |
|---|---|---|
| REQ-ORG-001 | **When** an org is created without a parent, the system shall link it to its tenant (`org#tenant`). When created with a parent, the system shall link it to the parent (`org#parent`) and record the full ancestor chain. | T: `http::management_audit_and_actions` |
| REQ-ORG-002 | Creating a child org shall require `can_manage` on its parent. For a root org, the system shall allow tenant managers or a user with a tenant-wide browser session outside impersonation. For self-service creation the system shall commit the new org and the creator's owner membership together. | T: `http::management_audit_and_actions`, `onboarding::a_new_user_can_sign_in_and_own_an_organization` |
| REQ-ORG-003 | The system shall let ownership and administration of an org flow down to all its descendants. | T: `authz engine::nested_org_inheritance` |
| REQ-ORG-004 | **When** a root org is read, the system shall list its sign-in URLs: its `{org}.{tenant}.{base}` subdomain and its verified custom domains. | T: `http::management_audit_and_actions` |
| REQ-ORG-005 | **When** a member is added to an org, the system shall write the membership row and the role tuple in the same audited transaction, and record `member.added`. | T: `http::oauth_authorization_code_flow_end_to_end` |
| REQ-ORG-006 | **If** a principal being added does not exist in the tenant, **then** the system shall reject the request. | T: `members::members_and_their_roles`; R: `store::members::add` |
| REQ-ORG-007 | The system shall let only principals with `owner` on the org grant the `owner` role. | T: `members::members_and_their_roles`; R: `api::members::add` |
| REQ-ORG-008 | **When** a member is removed, the system shall delete the membership row and every role tuple held directly on the org, and record `member.removed`. | T: `members::members_and_their_roles`; R: `store::members::remove` |
| REQ-ORG-009 | **When** a member's roles are replaced, the system shall require an existing membership and a non-empty set of known roles, write and delete the role tuples so that exactly those roles remain, and require `owner` to grant `owner`. | T: `members::members_and_their_roles` |
| REQ-ORG-010 | **When** a user selects a workspace, the system shall save the organization and optional project to that browser session only if they can enter the organization and view the project in it. **When** an OAuth authorization uses the saved context, tokens and validation responses shall include the authorized identifiers, and the system shall reject the grant when access to that context is lost. | T: `me::active_workspace_is_carried_by_authorization_and_token_validation` |
| REQ-ORG-010 | Team members shall be users or service accounts of the tenant (anything else is 404). Adding or removing members shall need `can_manage` on the team (its maintainers and the org's admins); making someone a maintainer shall need `can_manage` on the org. Removals shall be audited as `team.member_removed`. | T: `teams_domains::team_members_come_and_go` |

## 5. Custom domains (DOM)

| Id | Requirement | Verification |
|---|---|---|
| REQ-DOM-001 | **When** a custom domain is added, the system shall normalize the hostname, store it as *pending*, and return a TXT challenge for `_oauthz-challenge.<host>` with a random token. | T: `http::management_audit_and_actions` |
| REQ-DOM-002 | **When** verification is requested, the system shall mark the domain verified only if a TXT record at the challenge name equals the token. It shall audit both the success (`domain.verified`) and the failure (`domain.verification_failed`). | T: `http::management_audit_and_actions`, `teams_domains::domains_verified_and_deleted` |
| REQ-DOM-003 | **While** a domain is pending, the system shall not route it to its tenant or org. | T: `http::host_routing_discovery_and_branding` |
| REQ-DOM-004 | **If** a hostname is under the base domain, or is already claimed, **then** the system shall reject it. | R: `store::domains::add` |
| REQ-DOM-005 | The system shall let a domain bound to an org be managed by that org's admins, and a tenant-level domain only by tenant admins. | T: `teams_domains::domains_verified_and_deleted`; R: `api::domains::require_manage` |
| REQ-DOM-006 | **When** a domain is deleted, the system shall record `domain.removed` and stop routing it at once. | T: `teams_domains::domains_verified_and_deleted` |

## 6. Service accounts and personal access tokens (PAT)

| Id | Requirement | Verification |
|---|---|---|
| REQ-PAT-001 | **When** a PAT is created, the system shall return its plaintext once and store only its SHA-256 hash. | T: `token::tests::generate_parse_verify` |
| REQ-PAT-002 | The system shall accept as a PAT only strings of the form `oaz_pat_` + 43 base64url characters. | K: `logic::secret::proofs::classification_is_exact` |
| REQ-PAT-003 | **If** a PAT is unknown, expired or revoked, or its owner is disabled, **then** the system shall respond 401 without saying which. | T: `principals::service_accounts_and_tokens`; R: `store::principals::authenticate_pat` |
| REQ-PAT-004 | **Where** a PAT is org-scoped, the system shall allow access only to objects owned by that org or its descendants (orgs, teams, projects, apps, org-bound SAs). It shall deny tenant- and system-level objects and objects of unknown ownership. | R: `auth::Auth::within_org_scope` |
| REQ-PAT-005 | **If** an org-scoped token requests a token for an org outside its own subtree, **then** the system shall reject it. | T: `principals::service_accounts_and_tokens`; R: `api::principals::create_token` |
| REQ-PAT-006 | A personal access token shall not create a person's own tokens (`/me/tokens`); a service account's tokens may be created with any credential that may manage the service account. A person's own tokens shall expire within 1–365 days (90 by default) and a service account's within 1–3650 days or never. A service account shall not disable or delete itself. | T: `principals::service_accounts_and_tokens` |

## 7. Authorization (ReBAC) (AUTHZ)

| Id | Requirement | Verification |
|---|---|---|
| REQ-AUTHZ-001 | The system shall evaluate permissions by the Zanzibar-style schema. Operators bind in the order `but not` > `and` > `or`, and the schema supports direct grants, usersets (`team#member`), wildcards (`user:*`) and tuple-to-userset (`x from parent`). | T: `authz engine::*`, `schema::tests::parses`, `schema::tests::syntax_errors`, `schema::tests::validation_errors`, `schema::tests::extends` |
| REQ-AUTHZ-002 | **If** relationships form a cycle, **then** `check` shall terminate (visited set plus depth limit) and return a definite answer. | T: `engine::cycles_terminate` |
| REQ-AUTHZ-003 | **If** a tuple names an unknown type or relation, or a subject type that the relation does not allow, **then** the system shall reject the write. | T: `engine::rejects_invalid_tuples`, `authz_api::tuple_writes_and_checks` |
| REQ-AUTHZ-004 | **When** a tuple is deleted, the system shall immediately stop granting every permission derived from it. | T: `engine::delete_revokes` |
| REQ-AUTHZ-005 | The system shall scope all tuples to a tenant. A check in one tenant shall never read another tenant's tuples. | R: `store::tuples` |
| REQ-AUTHZ-006 | **When** tuples are written through the API, the system shall record `authz.tuples_written` in the same transaction. | T: `http::management_audit_and_actions` |
| REQ-AUTHZ-007 | `list_objects(type, relation, subject)` shall return exactly the objects of that type on which `check` grants the relation to the subject, found by reverse expansion from the subject (and its type's wildcard) over the tenant's subject index; **if** the expansion exceeds 100,000 relations, **then** it shall fail rather than return a partial list. | T: `engine::list_objects_matches_brute_force`, `http::pg_list_objects` |
| REQ-AUTHZ-008 | The relationship API shall refuse (400) a write with no tuples or more than 1000, and (403) a change to an `impersonator` grant made while impersonating. **If** the relationships cannot be read, **then** a check shall fail with 500, never answer "not allowed". | T: `authz_api::tuple_writes_and_checks` |

## 8. Audit (AUD)

| Id | Requirement | Verification |
|---|---|---|
| REQ-AUD-001 | The system shall perform every mutation inside an AuditedTx. | R: all `store::*` writers |
| REQ-AUD-002 | **If** an AuditedTx would commit without at least one recorded event, **then** the system shall roll it back and fail with `Unaudited`. | T: `http::mutations_without_audit_events_are_refused` |
| REQ-AUD-003 | The system shall store each event with its type, tenant, actor kind/id/credential, resource, org, request id, client IP, user agent, timestamp and data. | T: `http::management_audit_and_actions` |
| REQ-AUD-004 | The system shall pin an event's tenant at the moment it is recorded. A later tenant switch on the same transaction shall not re-stamp it. | R: `AuditedTx::record` |
| REQ-AUD-005 | The database shall reject `UPDATE` and `DELETE` on audit events, except for the retention job, which sets `oauthz.audit_retention`. | T: `http::mutations_without_audit_events_are_refused` |
| REQ-AUD-006 | **When** a security-relevant non-mutation occurs (e.g. a failed login), the system shall record it as a standalone event. | T: `http::oauth_authorization_code_flow_end_to_end` |
| REQ-AUD-007 | The system shall let tenant admins query all of their tenant's events, and org admins only their org's events. | T: `http::management_audit_and_actions` |
| REQ-AUD-008 | Every event type shall have a stable name and a description in one catalog, exposed at `/api/v1/actions/events`. | T: `audit::tests::catalog_is_consistent` |
| REQ-AUD-009 | **Where** audit sinks are configured (`OAUTHZ_AUDIT_SINKS`: HTTP, TCP, file or stdout, each with event type, tenant and field filters), the system shall queue every committed audit event for each sink in the transaction that records it, and deliver it to the sink as one JSON line (`"kind": "oauthz.audit"`, the export fields) until the sink accepts it. A failing sink shall keep its backlog without delaying requests or other sinks; delivered events shall not be sent again, and delivery and failures shall be counted in the metrics. An invalid sink configuration shall stop the server at start. | T: `http::audit_events_stream_to_jsonl_sinks`, `audit_stream::workers_ship_and_retry`, unit `audit_stream::tests` |

## 9. Actions v2: webhooks and function hooks (ACT)

| Id | Requirement | Verification |
|---|---|---|
| REQ-ACT-001 | The system shall support targets of type `webhook` (asynchronous, retried), `call` (synchronous, the response may replace the payload) and `async` (synchronous fire-and-forget). | T: `http::management_audit_and_actions`, `actions::deliveries_targets_and_calls` |
| REQ-ACT-002 | The system shall sign every delivery with `Oauthz-Signature: t=<unix>,v1=hex(HMAC-SHA256(key, "<t>.<body>"))`. | T: `webhook::tests::roundtrip`, `http::management_audit_and_actions` |
| REQ-ACT-003 | The system shall seal each target's signing key with the master key, and return the key only when the target is created. | R: `store::actions` |
| REQ-ACT-004 | The system shall accept execution conditions only of the forms `event:*`, `event:<group>.*`, `event:<type>`, `function:{pre_userinfo,pre_access_token,pre_id_token,pre_saml_response}` and `request:`/`response:` patterns. | T: `actions::tests::conditions`, `actions::deliveries_targets_and_calls` |
| REQ-ACT-010 | **When** an AuditedTx commits, the system shall enqueue one delivery for each matching webhook execution in the same transaction (transactional outbox), then notify `oauthz_deliveries`. | T: `http::management_audit_and_actions`, `actions::worker_delivers_on_notify` |
| REQ-ACT-011 | Delivery workers shall claim due deliveries with `FOR UPDATE SKIP LOCKED` under a lease, so that no delivery is processed by two workers at once. | R: `store::actions::claim_due` |
| REQ-ACT-012 | **If** a delivery fails, **then** the system shall retry it after `min(5·2^(n−1), 3600)` seconds. The delay shall always lie in [5 s, 1 h], shall not decrease as attempts grow, and shall at most double per step. After 10 attempts the delivery shall be dead-lettered. | K: `logic::backoff::proofs::bounded_and_monotone`; T: `logic::backoff::tests::schedule`, `actions::deliveries_targets_and_calls` |
| REQ-ACT-020 | **Where** a `function:<name>` execution exists, the system shall call its targets in order. Each target receives the current payload and may return a replacement. | T: `http::management_audit_and_actions` |
| REQ-ACT-021 | **Where** an execution has `interrupt_on_error`, **if** one of its targets fails, **then** the system shall abort the operation. Otherwise it shall skip the failed target. A target listed more than once shall be called once per listing, in order. | T: `actions::deliveries_targets_and_calls`; R: `actions_runtime::invoke_sync` |

## 10. Users and credentials (USR)

| Id | Requirement | Verification |
|---|---|---|
| REQ-USR-001 | The system shall keep usernames unique per tenant (case-insensitive), and keep verified emails unique per tenant. | R: `0001_init.sql` unique indexes |
| REQ-USR-002 | **If** a user has neither a username nor an email, or a username contains `@` or whitespace, **then** the system shall reject it. | R: `store::users::validate` |
| REQ-USR-003 | The system shall let only principals with tenant `can_manage` create, list or reset the password of users, except that principals with tenant `can_impersonate` may also list and read them, to find whom to impersonate. A user may read themselves. | T: `http::oauth_authorization_code_flow_end_to_end`, `users::administering_users`, `users::impersonators_find_users` |
| REQ-USR-004 | **When** a password credential is set, the system shall store only an Argon2id PHC hash (19 MiB, t=2, p=1) and record `user.credential_added`. | T: `password::tests::hash_and_verify` |
| REQ-USR-005 | **If** a password is shorter than 8 or longer than 256 characters, **then** the system shall reject it. | T: `password::tests::hash_and_verify`, `http::oauth_authorization_code_flow_end_to_end` |
| REQ-USR-006 | **When** a login names an email, the system shall match only users whose email is verified. | R: `store::users::find_for_login` |
| REQ-USR-007 | Tenant administrators shall end a user's sessions (one or all), remove their authenticators, revoke their personal access tokens, deactivate, invite (active users only) and delete them; deleting or deactivating a user shall end their sessions, and a new password shall unless `end_sessions` is false. An administrator shall not deactivate or delete themselves. | T: `users::administering_users` |

## 11. Authentication building blocks

### 11.1 Password verification (PWD)

| Id | Requirement | Verification |
|---|---|---|
| REQ-PWD-001 | **When** a login names an unknown account, the system shall still verify against a dummy Argon2 hash, so that response time does not reveal whether the account exists. | T: `password::tests::hash_and_verify` |
| REQ-PWD-002 | The system shall hash and verify passwords on blocking threads, never on the async executor. | R: `api::users`, `oauth::login` |

### 11.2 TOTP (TOTP)

| Id | Requirement | Verification |
|---|---|---|
| REQ-TOTP-001 | The system shall generate RFC 6238 codes (SHA-1/256/512, 6 digits, 30 s period by default) that match the RFC test vectors. | T: `totp::tests::*` |
| REQ-TOTP-002 | **When** a code is submitted, the system shall accept it only for a time step within `[now − skew, now + skew]`. | K: `logic::totp::proofs::accepted_step_is_fresh_and_in_window` |
| REQ-TOTP-003 | The system shall accept a step only if it is strictly later than the last step used. Replaying an accepted code, or any older one, shall always fail. | K: `logic::totp::proofs::accepted_step_is_fresh_and_in_window`; T: `totp::tests::verify_with_skew_and_replay_protection` |
| REQ-TOTP-004 | The system shall compare the code against every candidate step without exiting early. | R: `logic::totp::select_step` |

### 11.3 Email / SMS one-time codes (OTP)

| Id | Requirement | Verification |
|---|---|---|
| REQ-OTP-001 | The system shall store OTP codes as an HMAC keyed outside the database and bound to the challenge id. | R: `authn::otp::CodeHasher` |
| REQ-OTP-002 | By default, codes shall be 6 digits, expire after 10 minutes, and allow 5 attempts. | R: `OtpPolicy::default` |
| REQ-OTP-003 | **When** the correct code is submitted for a live, unconsumed challenge within its attempt budget, the system shall accept it and mark the challenge consumed. The system shall accept a code in no other situation. | K: `logic::otp::proofs::single_step_safety` |
| REQ-OTP-004 | **If** a consumed challenge receives another submission, **then** the system shall answer `AlreadyUsed` and leave the challenge unchanged. | K: `logic::otp::proofs::single_step_safety` |
| REQ-OTP-005 | Over any sequence of submissions, the system shall accept at most one, and shall compare at most `max_attempts` codes. This bounds online guessing. | K: `logic::otp::proofs::sequence_bounds` |
| REQ-OTP-006 | The invariant `attempts ≤ max_attempts` shall hold after every submission, and attempts shall never decrease. | K: `logic::otp::proofs::single_step_safety` |
| REQ-OTP-007 | **Where** magic links are on (tenant setting `login.magic_link`, default on, with email codes on), a sign-in code email shall also carry a link `/login/flows/{flow}/otp/link?code=…` to the flow's current challenge. Opening it shall complete the email step (`amr` `otp`, method `magic_link`) only in the browser holding the flow cookie, under the same attempt budget and single use as the code; a request without the flow cookie (a forwarded link, a mail scanner) shall be refused without spending an attempt. | T: `http::mfa_otp_recovery_lockout_and_session_api` |

### 11.4 CAPTCHA (CAP)

| Id | Requirement | Verification |
|---|---|---|
| REQ-CAP-001 | **Where** a CAPTCHA provider is configured (reCAPTCHA v2/v3, hCaptcha or Turnstile), the system shall verify the response token server-side. | T: `captcha::tests::providers` |
| REQ-CAP-002 | **Where** reCAPTCHA v3 is used, **if** the score is below the threshold or the action does not match, **then** the system shall reject the token. | T: `captcha::tests::providers` |
| REQ-CAP-003 | **Where** the tenant requires a CAPTCHA and has a provider, the first step of a sign-in (before the user is identified) and self-registration shall be refused with 400 `captcha_required` without a token and `captcha_failed` when the provider rejects it. | T: `flows::captcha_guards_the_first_step` |

### 11.5 Passkeys (PK)

| Id | Requirement | Verification |
|---|---|---|
| REQ-PK-001 | The system shall register and authenticate WebAuthn passkeys, including discoverable credentials, with the relying-party id bound to the origin. | T: `passkey::tests::*`, `factors::usernameless_passkey_sign_in`, `factors::passkey_as_second_factor` |
| REQ-PK-002 | **If** the relying-party id does not match the origin, **then** the system shall refuse to configure the passkey service. | T: `passkey::tests::rp_must_match_origin` |

## 12. Membership policy (POL)

| Id | Requirement | Verification |
|---|---|---|
| REQ-POL-001 | An org's effective policy shall be its ancestors' policies tightened from root to leaf. | T: `policy::tests::inheritance_tightens` |
| REQ-POL-002 | Tightening shall never widen access. A value shall pass the result's allow-list only if it passes both inputs. An unrestricted list (`None`) shall stay unrestricted only if both inputs are unrestricted. Disjoint lists shall yield deny-all (`Some([])`). | K: `logic::allow_list::proofs::tighten_is_intersection` |
| REQ-POL-003 | The effective maximum authentication age shall be no larger than any ancestor's. | K: `logic::allow_list::proofs::min_bound_is_stricter` |
| REQ-POL-004 | Boolean requirements (`sso_required`, `mfa_required`) shall be true in the result if any ancestor sets them. | R: `MembershipPolicy::tighten` |
| REQ-POL-005 | **When** a session is evaluated, the system shall report every unmet requirement and classify it as recoverable by step-up (SSO, re-authentication, MFA, method) or not (email domain, IP). | T: `policy::tests::*` |

## 13. Signing keys and JWKS (KEY)

| Id | Requirement | Verification |
|---|---|---|
| REQ-KEY-001 | The system shall keep per-tenant signing keys for RS256 (2048-bit), ES256 (P-256) and EdDSA (Ed25519), with at most one active key per tenant and algorithm. | T: `keys::tests::generate_sign_verify_all_algs`; R: unique index |
| REQ-KEY-002 | **When** a tenant first needs to sign, the system shall generate its default key exactly once, even under concurrent requests (advisory lock), and record `key.created`. | T: `http::oauth_authorization_code_flow_end_to_end`, `signing::signing_keys_under_races_corruption_and_stale_caches` |
| REQ-KEY-003 | The system shall seal private keys at rest, bound to the key's id as context. | R: `store::keys` |
| REQ-KEY-004 | A key's `kid` shall be its RFC 7638 JWK thumbprint. | T: `keys::tests::rfc7638_thumbprint_example` |
| REQ-KEY-005 | **When** keys are rotated, the system shall make the new key active and retire the old one. The old key shall stay published for a grace period (24 h). The system shall record `key.rotated`. | R: `store::keys::install_active` |
| REQ-KEY-006 | `/oauth/jwks` shall publish only public members of active, next and in-grace retired keys, and shall never be empty. | T: `http::oauth_authorization_code_flow_end_to_end` |
| REQ-KEY-007 | **If** a stored key does not decode for its algorithm, **then** signing shall fail with 500 rather than sign with another key. Access tokens shall be verified against a cached JWKS, reloaded once when the token's key is unknown (rotated in on another instance), and shall be refused unless their `tenant_id` is the tenant of the host. | T: `signing::signing_keys_under_races_corruption_and_stale_caches` |

## 14. JSON Web Tokens (JWT)

| Id | Requirement | Verification |
|---|---|---|
| REQ-JWT-001 | **If** a token has `alg: none` or an unsupported algorithm, **then** the system shall reject it. | T: `jwt::tests::roundtrip_and_failures` |
| REQ-JWT-002 | **If** the token's algorithm does not match the JWK's key type or declared `alg`, **then** the system shall reject the signature (no algorithm confusion). | T: `keys::tests::generate_sign_verify_all_algs` |
| REQ-JWT-003 | **If** the signature, issuer or expected `typ` does not match, **then** the system shall reject the token. | T: `jwt::tests::roundtrip_and_failures` |
| REQ-JWT-004 | The system shall treat a token as unexpired exactly while `now ≤ exp + leeway`. Leeway shall be non-negative and bounded. Expiry shall be monotone in time, and no extreme claim value shall overflow into validity. | K: `logic::time_window::proofs::exp_semantics` |
| REQ-JWT-005 | **Where** a token has `nbf`, the system shall treat it as valid only once `now + leeway ≥ nbf`. | K: `logic::time_window::proofs::nbf_semantics` |
| REQ-JWT-006 | `at_hash` shall be the left half of the access token's hash under the signing algorithm's hash function (OIDC Core §3.1.3.6). | T: `jwt::tests::at_hash_matches_oidc_example` |

## 15. Projects and OAuth client registration (APP)

| Id | Requirement | Verification |
|---|---|---|
| REQ-APP-001 | An app's `client_id` shall be its zid. | T: `http::oauth_authorization_code_flow_end_to_end` |
| REQ-APP-002 | **When** a confidential app (`web`, `service`) is created, the system shall return its client secret once and store only the secret's hash. Public apps (`spa`, `native`, `device`) shall have no secret. | T: `http::oauth_authorization_code_flow_end_to_end`, `apps::registration_and_update_rules` |
| REQ-APP-003 | **If** a redirect URI is relative, has a fragment or userinfo, or uses plain `http` for a non-loopback host, **then** the system shall reject the registration. Exception: `http://localhost` is accepted while the deployment itself runs on http. Custom schemes shall be reverse-DNS. | T: `oidc::redirect::tests::registration`, `http::oauth_authorization_code_flow_end_to_end` |
| REQ-APP-004 | **If** a public client is registered for `client_credentials`, or an `authorization_code` client is registered without a redirect URI, **then** the system shall reject it. | T: `apps::registration_and_update_rules`; R: `store::apps::create` |
| REQ-APP-005 | The system shall let only principals with `can_edit` on the project create apps. Rotating a secret shall require `admin` on the app. | R: `api::projects` |
| REQ-APP-006 | App names shall be 1–200 characters and descriptions at most 2000; grant types shall be ones the system implements. An update shall re-check every rule of registration on the resulting app. Only confidential apps have a secret to rotate. | T: `apps::registration_and_update_rules` |
| REQ-APP-007 | A principal with `can_manage` on a project may list, replace, or revoke direct user grants of `owner`, `editor`, or `viewer` within the tenant. The operation shall preserve inherited access and audit changes. | T: `onboarding::a_new_user_can_sign_in_and_own_an_organization` |
| REQ-APP-008 | The system shall let tenant and organization managers register OAuth clients directly in their scope. Each client shall have its own ID and registered redirects. An organization-owned client shall default to its owner and shall issue grants only within the owner's org subtree. | T: `apps::tenant_and_organization_clients_work_without_projects` |

## 16. Authorization endpoint (OAUTH-AUTHZ)

| Id | Requirement | Verification |
|---|---|---|
| REQ-OAUTH-AUTHZ-001 | **If** the `client_id` is unknown in the host's tenant, **then** the system shall show an error page and shall not redirect. | T: `authorize::authorization_requests`; R: `oauth::authorize::authorize` |
| REQ-OAUTH-AUTHZ-002 | **If** `redirect_uri` is missing or does not match a registered URI, **then** the system shall show an error page and shall not redirect. | T: `http::oauth_authorization_code_flow_end_to_end` |
| REQ-OAUTH-AUTHZ-003 | A redirect URI shall match only by exact string comparison, except that for loopback IP URIs (`127.0.0.1`, `[::1]`) only the port may differ (RFC 8252 §7.3). A URI with a fragment shall never match. | K: `logic::redirect::proofs::non_loopback_requires_exact_match`, `logic::redirect::proofs::loopback_only_port_varies`; T: `logic::redirect::tests::exact_and_loopback` |
| REQ-OAUTH-AUTHZ-004 | **If** PKCE is missing, the method is not `S256`, or the challenge is not 43 base64url characters, **then** the system shall redirect with `invalid_request`. | T: `oidc::pkce::tests::rfc7636_appendix_b`, `http::oauth_authorization_code_flow_end_to_end` |
| REQ-OAUTH-AUTHZ-005 | **If** `response_type` is not `code` or the client may not use the authorization code grant, **then** the system shall redirect with the matching error. **If** a request object cannot be verified (REQ-JAR-001), **then** the system shall show an error page with `invalid_request_object` and shall not redirect. | T: `authorize::authorization_requests`; R: `oauth::authorize::authorize` |
| REQ-OAUTH-AUTHZ-006 | The system shall grant only requested scopes that the client allows. Clients without an allow-list may receive only the standard OIDC scopes. | T: `oidc::scope::tests::parse_grant_subset`, `authorize::authorization_requests` |
| REQ-OAUTH-AUTHZ-007 | The system shall take the org context from the host when the host is an org host, and otherwise from `org_id`. **If** `org_id` names an org outside the tenant, **then** the system shall reject the request. | T: `http::oauth_authorization_code_flow_end_to_end`, `authorize::authorization_requests` |
| REQ-OAUTH-AUTHZ-008 | **While** a valid session cookie exists and neither `prompt=login` nor `max_age` forces re-authentication, the system shall complete the request without showing a login page (SSO). | T: `http::oauth_authorization_code_flow_end_to_end` |
| REQ-OAUTH-AUTHZ-009 | **When** `prompt=none` is requested and no usable session exists, the system shall redirect with `login_required`. When re-authentication would be required, it shall redirect with `interaction_required`. | T: `http::oauth_authorization_code_flow_end_to_end`, `authorize::authorization_requests` |
| REQ-OAUTH-AUTHZ-010 | **When** `max_age` has elapsed since the session's last authentication, the system shall require re-authentication. | T: `authorize::authorization_requests`; K: `logic::time_window::proofs::exp_semantics` (the `max_age` check reuses `not_expired`); R: `oauth::authorize::finish` |
| REQ-OAUTH-AUTHZ-011 | Every response redirected to the client shall carry `state` (if sent) and `iss` (RFC 9207). | T: `http::oauth_authorization_code_flow_end_to_end` |
| REQ-OAUTH-AUTHZ-012 | Authorization codes shall be 256-bit random values, single-use, bound to client, redirect URI, PKCE challenge, session, org, scopes and nonce, stored hashed, and valid for 60 s. | R: `oauth::authorize::finish`; K: `logic::grant::proofs::code_redemption` |
| REQ-OAUTH-AUTHZ-013 | **If** the user is not active, **then** the system shall redirect with `access_denied`. | T: `authorize::authorization_requests`; R: `oauth::authorize::finish` |

## 17. Login flow (LOGIN)

| Id | Requirement | Verification |
|---|---|---|
| REQ-LOGIN-001 | **When** interaction is needed, the system shall freeze the validated authorization request into a flow that expires after 30 minutes. It shall bind the flow to the browser with a random cookie (`HttpOnly`, `SameSite=Lax`, `Path=/login`, `Secure` on https), storing only the cookie's hash. | T: `http::oauth_authorization_code_flow_end_to_end` |
| REQ-LOGIN-002 | **If** a flow request arrives without the matching binding cookie, **then** the system shall reject it with 403. This protects against flow theft and login CSRF. | T: `http::oauth_authorization_code_flow_end_to_end` |
| REQ-LOGIN-003 | **If** a flow is completed or expired, **then** the system shall reject further steps with 410. | T: `flows::flow_lifecycle`, `flows::flow_failures_and_races` |
| REQ-LOGIN-004 | The system shall allow at most 5 credential attempts per flow. | R: `oauth::login::password` |
| REQ-LOGIN-005 | **If** the credentials are wrong, the account is unknown or the account is inactive, **then** the system shall answer with one generic message and record `session.login_failed` with the reason. | T: `http::oauth_authorization_code_flow_end_to_end`, `factors::password_and_code_refusals`, `factors::usernameless_passkey_sign_in` |
| REQ-LOGIN-006 | **When** the password step succeeds, the system shall do three things in one audited transaction: create a session that records the authentication event, mark the flow completed (single use), and record `session.login_succeeded`. It shall then set the session cookie. | T: `http::oauth_authorization_code_flow_end_to_end` |
| REQ-LOGIN-007 | **When** the login completes, the system shall continue the frozen authorization request: membership, policy, code issuance (§16). | T: `http::oauth_authorization_code_flow_end_to_end` |
| REQ-LOGIN-008 | The system shall serve a built-in HTML login page, and JSON endpoints that a hosted UI can drive with the same guarantees. | T: `http::oauth_authorization_code_flow_end_to_end`, `login_page::fallback_page`, `login_page::hosted_ui_takes_over`, unit `login::page::tests::every_stage_renders_its_forms` |
| REQ-LOGIN-009 | **If** storage fails while a flow is created, assessed or completed (including recording a failed attempt), **then** the system shall respond 500 (a form submission is instead sent back to the sign-in page with an error), and shall roll back the transaction that failed; steps committed before it stand (a flow whose authorization code could not be stored is spent). Marking a denied flow complete is best effort: the denial is answered even if it fails. **When** a flow completes, the system shall check the frozen request and the session again: an organization that does not parse is refused, a session that comes back without sign-in events, or that ended while the flow ran, must sign in again, and a flow completed by a concurrent request is 410. A flow that re-verifies a session shall accept only that session's user. | T: `flows::flow_failures_and_races` |
| REQ-LOGIN-010 | A user shall be able to present their unverified email with their password. A successful password step shall require email verification when an email provider is configured. The address shall remain unverified until a verification code succeeds. | T: `onboarding::a_new_user_can_sign_in_and_own_an_organization`, `onboarding::password_sign_in_can_resume_pending_email_verification` |

## 18. Token endpoint — client authentication (OAUTH-CLIENT)

| Id | Requirement | Verification |
|---|---|---|
| REQ-OAUTH-CLIENT-001 | The system shall authenticate confidential clients with `client_secret_basic`, `client_secret_post` or `private_key_jwt` (§25.9). It shall accept public clients with `none` (client_id only). **Where** an app registers a `token_endpoint_auth_method`, only that method shall be accepted. A `private_key_jwt` assertion shall live at most 5 minutes, measured from its `iat` and from now. | T: `http::oauth_authorization_code_flow_end_to_end`, `http::advanced_oauth_protocols`, `proof::tests::client_assertions` |
| REQ-OAUTH-CLIENT-002 | **If** a request uses more than one authentication method, a confidential client sends no secret, or a public client sends one, **then** the system shall reject it. | T: `http::advanced_oauth_protocols`; R: `oauth::token::authenticate_client` |
| REQ-OAUTH-CLIENT-003 | **If** client authentication fails, **then** the system shall respond 401 `invalid_client` with `WWW-Authenticate`. | T: `http::oauth_authorization_code_flow_end_to_end`, `token::client_authentication_and_grants` |
| REQ-OAUTH-CLIENT-004 | **When** decoding Basic credentials, the system shall split at the last colon, because client ids (zids) contain colons. | T: `http::oauth_authorization_code_flow_end_to_end` |
| REQ-OAUTH-CLIENT-005 | Every token endpoint response shall carry `Cache-Control: no-store`. | T: `http::oauth_authorization_code_flow_end_to_end` |
| REQ-OAUTH-CLIENT-006 | **If** the `grant_type` is not one the system implements, **then** the system shall respond `unsupported_grant_type`; **if** a client uses a grant type it is not registered for, or `client_credentials` or token exchange without being confidential, **then** `unauthorized_client`. | T: `token::client_authentication_and_grants`; R: `oauth::token::token_inner` |
| REQ-OAUTH-CLIENT-007 | **If** storage fails while a token, introspection or revocation request is handled, **then** the system shall respond 500 `server_error` (introspection: inactive) and issue or change nothing. This includes failing to look up the authenticating client or the token's user (also the subject's user and the requested audience in a token exchange), failing to load the signing key or the tenant's token lifetimes or to store a refresh token while issuing, and, for revocation of an access token, failing to load the keys to verify it. | T: `token::codes_and_refresh_tokens_outlive_nothing`, `token::storage_failures_are_server_errors`, `token::token_exchange_refusals` |

## 19. Token endpoint — authorization code grant (OAUTH-CODE)

| Id | Requirement | Verification |
|---|---|---|
| REQ-OAUTH-CODE-001 | **When** a code, refresh token, device code or backchannel authentication request is redeemed, the system shall check it and mint the tokens (database reads, Actions functions) without holding a transaction or a lock, then check the user's organization and project membership again, lock its row and store the result only if the row is unchanged and still unexpired, so that concurrent redemptions serialize and no redemption holds a database connection while it waits for another; **if** the row changed, **then** it shall start over (also when minting failed: a concurrent redemption makes it a replay), and **if** it changed at each of three attempts, **then** answer `invalid_grant` and issue nothing. Polls shall tell `slow_down` from the row as it is when they update it. | T: `token::redemptions_start_over_when_their_row_changes`, `token::redemptions_check_membership_after_minting_and_expiry_under_the_lock`, `device::device_grant_edges`, `ciba::ciba_redemption_starts_over_when_the_request_changes`, `ciba::ciba_organizations`; R: `store::oauth::lock_code`, `oauth::token::REDEEM_ATTEMPTS` |
| REQ-OAUTH-CODE-002 | The system shall issue tokens for a code if and only if all of these hold: the code exists, is unconsumed, is unexpired, was issued to the authenticated client, the `redirect_uri` matches, and the PKCE verifier matches. | K: `logic::grant::proofs::code_redemption` |
| REQ-OAUTH-CODE-003 | A consumed code shall never yield tokens again. | K: `logic::grant::proofs::code_redemption`; T: `http::oauth_authorization_code_flow_end_to_end` |
| REQ-OAUTH-CODE-004 | **If** the owning client presents an already-consumed code, **then** the system shall respond `invalid_grant`, revoke the refresh family and the access token issued from it, and record `token.code_replay_detected`. Other clients shall get `invalid_grant` only. | K: `logic::grant::proofs::code_redemption`; T: `http::oauth_authorization_code_flow_end_to_end` |
| REQ-OAUTH-CODE-005 | The PKCE verifier shall be 43–128 unreserved characters, and `BASE64URL(SHA256(verifier))` shall equal the challenge, compared in constant time. | K: `logic::pkce::proofs::verifier_syntax`, `logic::pkce::proofs::ct_eq_is_equality`; T: `oidc::pkce::tests::rfc7636_appendix_b` |
| REQ-OAUTH-CODE-006 | **If**, at redemption, the user is inactive, the session has ended, or the user is no longer a member of the code's org, **then** the system shall respond `invalid_grant`. | T: `http::oauth_authorization_code_flow_end_to_end` (session), `token::codes_and_refresh_tokens_outlive_nothing`; R: `oauth::token::code_grant` |
| REQ-OAUTH-CODE-007 | **When** tokens are issued, the system shall return an RFC 9068 access token (`typ: at+jwt`, 15 min). With `openid`, it shall add an ID token (1 h) carrying `nonce`, `at_hash`, `auth_time`, `amr`, `sid`, `azp` and `org_id`. It shall add a refresh token (30 d) when the client may refresh. | T: `http::oauth_authorization_code_flow_end_to_end` |
| REQ-OAUTH-CODE-008 | **When** tokens are issued, the system shall record `token.issued` with the client, grant type, subject, scopes, jti and refresh family. | T: `http::oauth_authorization_code_flow_end_to_end` |

## 20. Token endpoint — refresh token grant (OAUTH-RT)

| Id | Requirement | Verification |
|---|---|---|
| REQ-OAUTH-RT-001 | The system shall rotate a refresh token (mark it used and issue a successor in the same family) if and only if all of these hold: the token exists, belongs to the authenticated client, is not revoked, unused and unexpired, the requested scope is a subset of the grant, and the subject is still active. | K: `logic::grant::proofs::refresh_rotation` |
| REQ-OAUTH-RT-002 | **If** the owning client presents a used token of an unrevoked family, **then** the system shall revoke the whole family, record `token.refresh_reuse_detected`, and respond `invalid_grant`. | K: `logic::grant::proofs::refresh_rotation`; T: `http::oauth_authorization_code_flow_end_to_end` |
| REQ-OAUTH-RT-003 | A used or revoked refresh token shall never be rotated. | K: `logic::grant::proofs::refresh_rotation` |
| REQ-OAUTH-RT-004 | **If** the requested scope exceeds the original grant, **then** the system shall respond `invalid_scope`. | K: `logic::allow_list::proofs::subset_sound`; T: `http::oauth_authorization_code_flow_end_to_end` |
| REQ-OAUTH-RT-005 | "Subject active" shall mean: the user is active, the bound session (if any) is live, and the user is still a member of the bound org (if any). | T: `token::codes_and_refresh_tokens_outlive_nothing`; R: `oauth::token::refresh_grant` |

## 21. Token endpoint — client credentials grant (OAUTH-CC)

| Id | Requirement | Verification |
|---|---|---|
| REQ-OAUTH-CC-001 | The system shall issue `client_credentials` tokens only to confidential clients registered for that grant, with `sub` set to the client id. | T: `http::oauth_authorization_code_flow_end_to_end` |
| REQ-OAUTH-CC-002 | **When** client credentials are granted, the system shall issue neither an ID token nor a refresh token, and shall strip OIDC user scopes. | T: `http::oauth_authorization_code_flow_end_to_end` |

## 22. UserInfo, introspection, revocation and logout

| Id | Requirement | Verification |
|---|---|---|
| REQ-OAUTH-UI-001 | UserInfo shall require a valid, unrevoked access token with `openid` whose session (if any) is live. It shall return only the claims the token's scopes allow. | T: `http::oauth_authorization_code_flow_end_to_end`, `userinfo::userinfo_and_logout_edges` |
| REQ-OAUTH-UI-002 | **If** the bearer token is missing or invalid, **then** the system shall respond 401 with a `WWW-Authenticate: Bearer` challenge that also offers `DPoP algs` naming only the ML-DSA algorithms (REQ-PKJ-003). | T: `http::oauth_authorization_code_flow_end_to_end`, `userinfo::userinfo_and_logout_edges`, `http::advanced_oauth_protocols` |
| REQ-OAUTH-INT-001 | Introspection shall require client authentication. For a token that is invalid, expired, revoked, or bound to an ended session, it shall return `{"active": false}`. | T: `http::oauth_authorization_code_flow_end_to_end`, `token::client_authentication_and_grants` |
| REQ-OAUTH-INT-002 | Introspection shall report a refresh token as active only to the client it was issued to. | T: `token::codes_and_refresh_tokens_outlive_nothing`; R: `oauth::token::introspect` |
| REQ-OAUTH-REV-001 | **When** a client revokes one of its refresh tokens, the system shall revoke the whole family. When it revokes one of its access tokens, the system shall deny-list the token's jti until it expires. Either way it shall record `token.revoked`. | T: `http::oauth_authorization_code_flow_end_to_end` |
| REQ-OAUTH-REV-002 | **If** the token is unknown, malformed or belongs to another client, **then** revocation shall still answer 200 (RFC 7009 §2.2) and change nothing. | T: `http::oauth_authorization_code_flow_end_to_end`, `token::client_authentication_and_grants`, `token::codes_and_refresh_tokens_outlive_nothing` |
| REQ-OAUTH-LOGOUT-001 | **When** logout is requested, the system shall end the browser session, revoke its refresh tokens, clear the cookie, and record `session.logged_out`. | T: `http::oauth_authorization_code_flow_end_to_end` |
| REQ-OAUTH-LOGOUT-002 | **If** `post_logout_redirect_uri` is not registered for the client identified by `client_id` or a valid `id_token_hint`, **then** the system shall not redirect. | T: `http::oauth_authorization_code_flow_end_to_end`, `userinfo::userinfo_and_logout_edges` |

## 23. Discovery (OIDC-DISC)

| Id | Requirement | Verification |
|---|---|---|
| REQ-OIDC-DISC-001 | `/.well-known/openid-configuration` shall advertise the issuer of the request's host, and only implemented endpoints, grants, methods and algorithms. | T: `http::host_routing_discovery_and_branding` |

## 24. Branding (BRAND)

| Id | Requirement | Verification |
|---|---|---|
| REQ-BRAND-001 | The system shall resolve branding by layering defaults, then tenant, then each org from root to leaf. A later layer overrides only the fields it sets. | T: `branding::tests::layering` |

## 25. Provisioning, federation, hosted UI and operations

### 25.1 SCIM (SCIM)

| Id | Requirement | Verification |
|---|---|---|
| REQ-SCIM-001 | The system shall expose SCIM 2.0 `/scim/v2/Users`, `/Groups`, `/ServiceProviderConfig`, `/ResourceTypes` and `/Schemas` (RFC 7643/7644), authenticated with a bearer SCIM token (`oaz_scim_…`) that is tenant-wide or bound to one org. | T: `http::management_crud_teams_and_scim` |
| REQ-SCIM-002 | **When** a SCIM client creates, updates or deactivates a user or group, the system shall apply the change in an AuditedTx. Groups shall map to teams of the token's org, and group membership to `team#member` tuples. **When** a SCIM client replaces a group's members, the system shall change only the team's user members and keep its service-account members. | T: `http::management_crud_teams_and_scim`, `store::scim_group_replace_keeps_service_account_members` |
| REQ-SCIM-003 | **If** an org-bound token addresses a user who is not a member of its org, **then** the system shall respond 404. **When** an org-bound token deletes a user, the system shall remove the membership only. | T: `http::management_crud_teams_and_scim` |
| REQ-SCIM-004 | The system shall support `eq`, `co`, `sw` and `pr` filters on `userName`, `externalId`, `emails.value` and `displayName`, and pagination with `startIndex` / `count`. | T: `scim::tests::eq_filters`, `scim::tests::user_attrs_from_resource`, `scim::tests::filters_allow_bracketed_paths`, `scim::scim_discovery_and_tenant_wide_users` |

### 25.2 Federation (FED)

| Id | Requirement | Verification |
|---|---|---|
| REQ-FED-001 | **Where** an identity provider (OIDC, OAuth 2.0, or a well-known preset, REQ-FED-009) is enabled for the tenant or the flow's org, the login flow shall offer it and record `AuthMethod::Federated` with the IdP id. | T: `federation::github_and_oauth2_profiles`, `federation::microsoft_multi_tenant_issuer` |
| REQ-FED-002 | **Where** an org policy has `jit_provisioning`, **when** a federated user without membership signs in, the system shall add the membership with source `jit`. | T: `http::federation_jit_membership` |
| REQ-FED-003 | **Where** an IdP has `link_by_email`, the system shall link a federated identity to an existing user only when the IdP asserts the email is verified. Email addresses shall match without regard to case, here and when signing in by email, and no two accounts of a tenant shall hold one verified address in different cases. | T: `federation::linking_policy` |
| REQ-FED-004 | The system shall store IdP client secrets sealed with the master key (context `idp_secret:<id>`) and never return them from the API. | T: `http::management_crud_teams_and_scim` |
| REQ-FED-005 | A Sign in with Apple provider shall be configured with its Services ID (client ID), team ID, key ID and `.p8` private key (stored as the client secret; refused unless it is a P-256 key). Sign-in shall request `openid email name` with `response_mode=form_post`; the cross-site POST to `/login/callback` shall be passed on as a top-level GET so the flow cookie binds it. The token request shall carry a client secret JWT (ES256, `kid` the key ID, `iss` the team ID, `sub` the client ID, `aud` Apple's issuer, valid five minutes). The name Apple sends once in the `user` field shall fill only the profile name. | T: `http::apple_sign_in` |
| REQ-FED-006 | An LDAP provider (`kind` `ldap`) shall be configured with an `ldap://` or `ldaps://` URL and either a search base DN (with an optional parenthesized filter containing `{login}`, default `(\|(uid={login})(mail={login}))`, and an optional service account whose password is stored sealed as the client secret) or a user DN template containing `{login}`; other settings shall be refused. It shall not be offered as a button. **When** a password step does not match an active local account, the system shall try each enabled LDAP provider of the tenant or the flow's org with the same login name and password; a successful bind as the user's entry shall be a federated sign-in through that provider (same linking, JIT and org rules as other IdPs), with the subject taken from `ldap_id_attribute` (default `entryUUID`, else the DN). The login name shall be escaped for filters (RFC 4515) and DNs (RFC 4514); exactly one entry shall match a search; an empty password shall never be sent; **unless** private outbound targets are allowed, connections shall use LDAPS or StartTLS and public addresses only; every directory operation shall time out after 10 seconds, and an unavailable directory shall be logged and skipped. | T: `http::ldap_sign_in`, unit `login::ldap::tests::escapes` |
| REQ-FED-007 | **When** an OpenID Connect provider returns an ID token, the system shall verify its signature against the provider's JWKS (reloading a cached JWKS once when the key ID is unknown), `iss` (with `{tenantid}` replaced by the token's `tid` for Microsoft multi-tenant issuers), `exp`, `nonce` and `aud` (a list of several audiences requires `azp` to be the client ID), and shall refuse a token without a subject. An email missing from the ID token shall be taken from userinfo only when its `sub` matches. | T: `federation::oidc_id_token_checks`, `federation::microsoft_multi_tenant_issuer` |
| REQ-FED-008 | A GitHub provider shall use its configured authorization, token and userinfo endpoints (GitHub Enterprise Server), else github.com's, and take the email from the primary address, verified only when GitHub marks it verified. A Microsoft provider's `issuer` shall name the login host (national clouds), default `https://login.microsoftonline.com`. **When** JIT creates a user with neither a free username nor an email, the username shall be `<kind>_<subject>`; **if** the email belongs to any account, **then** JIT shall refuse with `account_exists`. | T: `federation::github_and_oauth2_profiles`, `federation::linking_policy` |
| REQ-FED-009 | The system shall offer presets for well-known providers that need only a client ID and secret: OpenID Connect presets (Google, GitLab, LinkedIn, Slack, Twitch, Salesforce, Yahoo, LINE, Kakao, Dropbox, Hugging Face) discover their endpoints from the provider's issuer, and hosted identity services (Okta, Auth0, OneLogin, ZITADEL) from `https://<domain>` built from a configured `domain`, which shall be a lower-case host name; Keycloak and Amazon Cognito shall require an `issuer`. OAuth 2.0 presets (GitHub, Facebook, X, Discord, Amazon, Spotify, Bitbucket, Reddit, Zoom, PayPal, Atlassian, NAVER) shall use the provider's endpoints unless endpoints are configured, its default scopes and extra authorization parameters, `client_secret_basic` where the provider requires it (else `client_secret_post`), and its profile's claim paths (nested keys and array indexes), taking the email from the provider's address list (GitHub, Bitbucket) when the profile has none, verified only when marked so. A configured `issuer` and `scopes` shall override the preset's. | T: `federation::social_presets`, unit `login::federation::tests::social_presets_resolve_their_issuers`, unit `login::federation::tests::claims_follow_paths` |
| REQ-FED-010 | **Where** an IdP has `trust_email`, an email address it returns shall count as verified (for providers that release only verified addresses without saying so); otherwise a claim mapping's `email_verified` shall be true only for `true`, `"true"` or `1`. | T: `federation::social_presets`, unit `login::federation::tests::claims_follow_paths` |

### 25.3 Step-up (STEP)

| Id | Requirement | Verification |
|---|---|---|
| REQ-STEP-001 | **When** a policy's unmet requirements are all step-up kinds, the login flow shall ask for the missing factor (TOTP, email/SMS OTP, passkey, recovery code or re-authentication) instead of denying access. | T: `http::mfa_otp_recovery_lockout_and_session_api`, `http::org_restrictions_key_rotation_and_membership_revocation`, `factors::passkey_as_second_factor`, `factors::totp_steps`, `flows::org_policy_stages` |
| REQ-STEP-002 | **Where** the tenant MFA mode is `required` (the default), **when** a user without a second factor signs in, the login flow shall enroll TOTP before completing. Email OTP is available only when enabled and an email provider is configured. | T: `http::mfa_otp_recovery_lockout_and_session_api` |

### 25.4 Hosted UI (UI)

| Id | Requirement | Verification |
|---|---|---|
| REQ-UI-001 | **Where** `OAUTHZ_UI_DIR` is set, the system shall serve the hosted UI at `/ui/`, answer unknown `/ui/*` paths with the SPA shell, serve hashed assets as immutable and redirect `/` to `/ui/`. | T: `http::hosted_ui_is_served_with_spa_fallback` |
| REQ-UI-002 | The hosted UI shall render the effective branding of the request host (theme, dark-mode theme, logo, dark-mode logo, favicon, custom CSS, text overrides), and the oauthz mark where no logo is set. | T (browser): `ui/e2e/admin.spec.ts` (branding; oauthz mark) |
| REQ-UI-003 | The hosted login shall drive every flow stage through the JSON flow API: identify (password, email code, passkey, IdPs, registration, CAPTCHA), step-up, TOTP enrollment, email verification, consent, denial, and the one-time display of recovery codes. | T (browser): `ui/e2e/console.spec.ts` (password, refusal, reset), `ui/e2e/stages.spec.ts` (TOTP enrollment and step-up, recovery code, email code, passkey, consent), `ui/e2e/admin.spec.ts` (external OIDC IdP) |
| REQ-UI-004 | The UI shall send `X-OAuthz-CSRF` on every API request authenticated by the session cookie, and on `reauthentication_required` send the user through `/login/start?prompt=login` and back. | R; T: `http::mfa_otp_recovery_lockout_and_session_api` (server side) |
| REQ-UI-005 | The console shall show each administrative section only to principals with the matching permission, and the server shall enforce every permission regardless of the UI. | T (browser): `ui/e2e/admin.spec.ts` (console permissions); T: server checks throughout `http::*` |
| REQ-UI-006 | **Where** the tenant's branding sets `custom_login_url`, the system shall send every new or unfinished login flow of the browser holding it to that page with the flow ID, the issuer and a flow handle in the URL fragment, accept the handle in place of the flow cookie on the flow API, and allow CORS on the flow API only from that page's origin, without credentials. | T: `custom_login::a_custom_page_drives_the_flow_and_oauthz_finishes_it`, `custom_login::unfinished_flows_go_back_to_the_custom_page` |
| REQ-UI-007 | **When** a flow driven with a flow handle completes, the system shall create no session and answer `redirect_to` `/login/flows/{id}/resume`. There it shall ignore any handle, ask the browser holding the flow cookie to confirm the account, and finish the flow only on a same-origin form `POST` from that browser. **Once** a handle has been accepted for a flow, every other completion path (the flow cookie alone, as in `/continue` or a factor) shall send the browser to that resume page instead of finishing. A stored `custom_login_url` that fails the current rules shall be ignored. | T: `custom_login::a_custom_page_drives_the_flow_and_oauthz_finishes_it` |
| REQ-UI-008 | **If** `custom_login_url` is set on an organization (other than resending a value stored before this rule, which is dropped), or is not an `https` URL (or `http://localhost` with at most a numeric port) or path without a fragment, **then** the system shall reject the branding with 400. | T: `custom_login::only_the_tenant_sets_a_safe_custom_login_page`, `domain::branding::tests::validation` |
| REQ-UI-009 | The hosted UI shall offer a Workspace page where users may choose or create an organization, choose a project within it when available, and save either an organization-only or organization-and-project workspace. | T (browser): `ui/e2e/console.spec.ts` (Workspace) |
| REQ-UI-010 | The hosted UI shall link the displayed logo to the effective logo destination inherited through tenant and organization branding, defaulting to `/`. Settings shall reject unsafe URL schemes and network-path references. | T: `branding::tests::validation`, `http::host_routing_discovery_and_branding`, `ui/e2e/admin.spec.ts` (branding) |
| REQ-UI-011 | The React SDK shall delegate login and logout to the application's OIDC provider, verify restored sessions before rendering protected content, and clear a locally cached user on a revoked session. A workspace choice shall apply immediately, clear a project when changing its organization, and request fresh tokens. The picker shall support custom captions and controls while preserving the same selection behavior. | T: `sdk/react/test/react.test.mjs` |

### 25.5 Operations (OPS)

| Id | Requirement | Verification |
|---|---|---|
| REQ-REDIS-001 | **Where** `REDIS_URL` is set, the system shall share rate-limit windows through Redis, and **if** Redis is unavailable, fall back to per-process limits. | T: `http::rate_limits_are_shared_through_redis` (CI Redis service) |
| REQ-OPS-001 | The system shall set security headers on every response (CSP with `frame-ancestors 'none'` on HTML, HSTS, `nosniff`, `DENY` framing, referrer policy). | T: `http::hardening_headers_cors_rate_limit_and_metrics` |
| REQ-OPS-002 | The system shall rate-limit every route per client IP (login, token and device routes in tighter buckets; health and readiness probes, metrics, `/tls/ask`, the static UI and `/.well-known/` metadata exempt) and answer 429 with `Retry-After` when exceeded. | T: `http::hardening_headers_cors_rate_limit_and_metrics`; R: `hardening::bucket` |
| REQ-OPS-003 | **Where** metrics are enabled, the system shall expose Prometheus metrics at `/metrics`, protected by `OAUTHZ_METRICS_TOKEN` when set. | T: `http::hardening_headers_cors_rate_limit_and_metrics` |
| REQ-OPS-004 | **When** the process receives SIGTERM or SIGINT, it shall stop accepting connections, finish in-flight requests, stop the background workers after their current round, close the database pool and exit, each step bounded by a timeout. | T: `shutdown::sigterm_drains_in_flight_requests_and_exits` |
| REQ-OPS-005 | `GET /tls/ask?domain=<host>` shall answer 200 only for the canonical host, existing tenant / root-org subdomains and verified custom domains, and 404 otherwise. | T: `http::hosted_ui_is_served_with_spa_fallback` (404 case) |
| REQ-OPS-006 | The system shall refuse outbound requests (webhooks, IdPs, back-channel logout) to private, loopback and link-local addresses unless `OAUTHZ_ALLOW_PRIVATE_OUTBOUND` is set. | T: `outbound` unit tests, `outbound::tests::resolver_drops_private_addresses` |
| REQ-OPS-007 | The system shall purge expired flows, codes, OTPs, sessions, tokens, used JWT ids, pushed requests, device codes, backchannel authentication requests and invitations, and apply per-tenant audit retention periodically: first after a random delay of up to a minute (so replicas do not run together), then every five minutes, until shutdown. A step that fails shall be logged and the others still run. | T: `http::housekeeping_purges_and_applies_retention`, `housekeeping::housekeeping_runs_on_a_timer_and_survives_failures` |
| REQ-OPS-008 | The system shall serve an OpenAPI 3.1 document of the management API at `/api/v1/openapi.json`, generated from the router (`scripts/gen-openapi.py`); every routed operation shall be documented, with its response body schema, and every documented operation routed. Every successful response the test suite sees shall match its documented schema. | T: `routes::tests::openapi_documents_every_route_and_nothing_else`, every `http::*` test (response check), `http::api_tour`; CI `gen-openapi.py --check` |
| REQ-OPS-009 | **Where** `OTEL_EXPORTER_OTLP_ENDPOINT` (or `…_TRACES_ENDPOINT`) is set, the system shall export request spans over OTLP/HTTP, continue an incoming W3C `traceparent`, and send `traceparent` on outgoing Actions calls. Span names and attributes shall carry the method and path only, never the query string. | T: `telemetry::traces_are_exported_and_propagated` |
| REQ-OPS-010 | **Where** built-in HTTPS is on (`OAUTHZ_TLS_LISTEN`) with ACME, **when** a TLS connection names a host the server serves (the canonical host, an existing tenant or root-org subdomain, a verified custom domain) and no valid certificate is stored, the system shall order one (TLS-ALPN-01 on the HTTPS listener) and serve it on that connection; it shall not contact the CA for a host it does not serve, nor answer a TLS-ALPN-01 connection without a pending order. Certificates, the account key and challenge certificates shall be stored in Postgres, keys sealed (and re-sealed by `oauthz rekey`); one order per host shall run at a time across instances, and a failed order shall back off (1 minute doubling to 6 hours). An instance waiting for another's order shall give up within its time budget. Certificates shall be renewed 30 days before expiry and dropped once their host is no longer served; a renewal whose host check fails (storage down) shall keep the certificate for the next run. | T: `http::builtin_tls_serving_and_refusals`, `acme::acme_issuance_reuse_and_renewal` (in-process ACME CA), `http::builtin_tls_acme_issuance_with_pebble` (with `OAUTHZ_TEST_PEBBLE`), `http::master_key_rotation_reseals_secrets`, unit `tls::tests::challenge_certificate_carries_the_acme_identifier`, `tls::tests::refusals_of_files_and_bounds` |
| REQ-OPS-011 | **Where** built-in HTTPS is on, the system shall offer HTTP/2 and HTTP/1.1 by ALPN. When `OAUTHZ_TRUST_PROXY_HEADERS=true`, a valid `X-Forwarded-Host` shall be used as the request authority for tenant routing independently of backend TLS SNI. Otherwise, or when no valid forwarded host is present, it shall answer 421 when `Host` does not match the TLS server name. It shall (unless `OAUTHZ_HTTP_REDIRECT=false`) redirect plain-HTTP requests to HTTPS with 308, except `/healthz`, `/readyz` and `/metrics`. **Where** `OAUTHZ_TLS_CERT_FILE` and `OAUTHZ_TLS_KEY_FILE` are set, that certificate shall be served for every host instead of ACME; an unreadable or invalid certificate, key or client CA file shall stop the listener at start, naming the file. A request without a `Host` header shall be answered for the TLS server name, by the tenant that name belongs to, and a client that has not finished its handshake within 10 seconds shall be disconnected. | T: `http::builtin_tls_serving_and_refusals`, `acme::redirect_needs_a_host`, `acme::acme_issuance_reuse_and_renewal` |
| REQ-OPS-012 | **Where** an operator maps a well-known route name to a public path (`OAUTHZ_ROUTE_<NAME>`, `OAUTHZ_ROUTES`), the system shall serve that route at the public path as well as its internal path, and shall use the public path in every URL it generates (discovery, redirects, cookie paths, links, SAML metadata, the hosted UI). It shall refuse to start with an unknown route name or a path that is malformed or overlaps another route. | T: `http::remapped_routes_are_served_and_advertised`, unit `paths::tests` |
| REQ-OPS-013 | Mutual TLS shall be required unless `OAUTHZ_MTLS` is `optional` (REQ-MTLS-010) or `disabled`: **if** `OAUTHZ_MTLS` is unset or `required` and the TLS listener, a server certificate source or `OAUTHZ_TLS_CA_FILE` is missing, or `OAUTHZ_HTTP_REDIRECT=false`, **then** the server shall refuse to start, naming the missing settings and `OAUTHZ_MTLS=disabled`; any other `OAUTHZ_MTLS` value shall be refused. With `disabled` no client certificate shall be requested. | T: unit `config::tls_tests::mtls_is_required_unless_disabled`, `config::tls_tests::mtls_can_be_disabled_explicitly` |
| REQ-OPS-014 | **Where** mutual TLS is required (`OAUTHZ_MTLS=required`, the default), the TLS listener shall complete a handshake only with a client presenting a certificate that chains to `OAUTHZ_TLS_CA_FILE` and allows client authentication; a client without one, or with one from another CA, shall get no HTTP answer. The TLS-ALPN-01 challenge handshake shall be the only exception. | T: `http::mtls_requires_a_client_certificate_from_the_ca` |
| REQ-OPS-015 | **Where** `OAUTHZ_CLIENT_TLS_CA_FILE` is set, outbound TLS (the shared HTTP client, SMTP, LDAP, audit sinks) shall trust its CAs next to the public roots; **where** `OAUTHZ_CLIENT_TLS_CERT_FILE` and `_KEY_FILE` are set, it shall present that certificate when a server asks. Only one of them, or a certificate and key that do not match, shall stop the server at start-up. | T: `http::mtls_requires_a_client_certificate_from_the_ca`, unit `config::tls_tests::client_tls_needs_cert_and_key_together`, `sender::tests::smtp_client_certificate` |
| REQ-OPS-016 | The `oauthz` binary shall offer, besides `serve` (the default): `version`; `healthcheck`, exiting 0 only when the local listener's `/readyz` answers 200 (an unspecified listen address meaning this host); `rekey`; `help`; and the management commands of REQ-OPS-021. Any other command shall fail. | T: `cli::version_and_unknown_commands`, `cli::healthcheck_asks_the_local_listener`, `cli::rekey_reports_what_it_resealed`, `cli::serve_with_builtin_tls` |
| REQ-OPS-017 | Every TLS connection the system accepts or opens (built-in HTTPS, the ACME challenge, outbound HTTP, SMTP, LDAP, ACME, OTLP, audit sinks, Postgres) shall be TLS 1.3 only, whatever `OAUTHZ_PQC_*` says: a peer offering only TLS 1.2 shall fail the handshake, inbound and outbound. The settings shall come from one policy (`oauthz-tls`), installed as the process-wide rustls provider before any TLS is set up; installing a second, different policy shall fail. | T: `tls::strict_peers_agree_on_ml_kem_and_refuse_classical_and_tls12`, `tls::loose_and_classical_policies_fall_back_but_stay_on_tls13`, `tls::install_makes_the_policy_the_process_default_once`, `http::builtin_tls_serving_and_refusals`, unit `sender::tests::smtp_client_certificate` |
| REQ-OPS-018 | `OAUTHZ_PQC_ENABLED` (default `true`) and `OAUTHZ_PQC_MODE` (`strict`, the default, or `loose`) shall choose the key exchange and ciphers; any other value shall stop the server at start. **Where** PQC is enabled and strict, the system shall offer and accept only ML-KEM key exchange (`X25519MLKEM768`, `SECP256R1MLKEM768`, `MLKEM1024`, `MLKEM768`) and 256-bit ciphers, and refuse peers offering only classical groups or AES-128. **Where** loose, it shall prefer ML-KEM and accept classical groups and AES-128. **Where** disabled, it shall use rustls's defaults. | T: `tls::policy_comes_from_the_environment`, `tls::strict_mode_offers_only_ml_kem_and_256_bit_ciphers`, `tls::strict_peers_agree_on_ml_kem_and_refuse_classical_and_tls12`, `http::builtin_tls_serving_and_refusals`, unit `config::tests::defaults_and_every_setting`, `config::tests::refusals` |
| REQ-OPS-019 | sqlx shall never negotiate TLS itself. **Where** `DATABASE_URL` asks for TLS (`sslmode=require`, `verify-ca`, `verify-full`), the system shall reach the database through a relay on a Unix socket in a private directory (mode 0700) that opens each connection with `SSLRequest` and a TLS 1.3 handshake under the policy, checking the certificate as `sslmode` says (`sslrootcert`, `sslcert`, `sslkey` honoured), and shall refuse to start if that handshake fails. **If** the policy is strict and the database is neither a Unix socket nor on a loopback address, `sslmode=disable`, `allow` and `prefer` shall stop the server at start. **Where** loose, `allow` and `prefer` shall try TLS and fall back to plain only if the server refuses it. | T: `tls::database_connections_are_planned_by_sslmode_and_policy`, `tls::database_connections_go_through_the_policy_relay`, `tls::database_client_certificates_and_url_errors`, `tls::database_certificate_checks_follow_sslmode`, `tls::servers_without_tls_are_refused_unless_fallback_is_allowed`, `tls::the_relay_socket_needs_a_usable_directory`, `tls::database_client_configuration_reports_bad_files`, `http::master_key_rotation_reseals_secrets` |
| REQ-OPS-020 | **Where** `OAUTHZ_CONFIG_FILE` names a YAML file, the system shall read its settings (keys named like the environment variables; maps and lists as JSON; `null` as unset), and a variable set in the environment shall win over the file. **If** the file cannot be read, is not a map of settings, or holds a name that is not a setting, **then** the server shall refuse to start, naming the file and the name. The shipped `oauthz.yaml` shall list every setting the server reads, with its default. | T: unit `config::file_tests::the_environment_wins_over_the_file`, `config::file_tests::settings_files_are_checked`, `config::file_tests::the_reference_file_holds_the_defaults`, `config::file_tests::the_reference_file_lists_every_setting_the_server_reads`, `cli::the_configuration_file_is_read_at_start` |
| REQ-OPS-021 | The `oauthz` binary shall offer a command for every operation of the management API (`oauthz <group> <command>`), built from the bundled `openapi.json`: path parameters as positional arguments, query parameters and request body fields as options typed and checked by the schema, `--data` (JSON, `@file`, `@-`) for a whole body under the field options, `--paginate` to follow cursor, audit-sequence or offset pages into one list (failing when a page repeats or lacks the list), and `oauthz api <METHOD> <PATH>` for any request; `help` shall describe each group and command. A response shall be printed as JSON (other content as it came); **if** the server refuses, **then** its status and problem shall go to standard error with exit code 1; **if** the command line is wrong (an unknown command or group included), **then** nothing shall be sent and the exit code shall be 2. A route without a command shall fail the build's tests. | T: unit `cli::internal_tests::every_operation_has_a_command`, `cli::internal_tests::operations_are_read_from_the_spec`, `cli::internal_tests::option_values_follow_the_field_type`, `cli::internal_tests::command_lines_are_parsed`, `cli::internal_tests::request_bodies_come_from_data_and_fields`, `cli::internal_tests::urls_fill_parameters_and_keep_the_base_path`, `cli::internal_tests::refusals_name_the_status_and_the_problem`, `management_cli::help_and_usage_need_no_server`, `management_cli::commands_call_the_management_api`, `management_cli::broken_pages_stop_pagination`, `management_cli::output_and_transfer_failures_exit_with_1`, `management_cli::the_binary_runs_management_commands` |
| REQ-OPS-022 | The management CLI shall take its token only from `OAUTHZ_TOKEN`, `OAUTHZ_TOKEN_FILE` or `--token-file`, never as an argument. It shall send it only over TLS under the policy of REQ-OPS-018 (with `OAUTHZ_CA_FILE` trusted next to the public roots), or over plain HTTP to a loopback address (judged by the address the connection goes to: the last `--resolve` for the host, else a loopback IP, `localhost` or `*.localhost`, which shall connect only to 127.0.0.1 or ::1 whatever DNS answers), never through a proxy; **if** `OAUTHZ_URL` names any other plain-HTTP destination or another scheme, **then** it shall refuse before connecting. **Where** `OAUTHZ_CERT_FILE` and `OAUTHZ_KEY_FILE` (or `--cert-file`, `--key-file`) are set, it shall present that client certificate (mutual TLS); one without the other shall be refused. A redirect shall not be followed. | T: unit `cli::internal_tests::tokens_go_only_over_https_or_to_this_machine`, `cli::internal_tests::leading_options_say_where_requests_go`, `cli::internal_tests::settings_come_from_options_over_the_environment`, `management_cli::connection_failures_name_their_cause`, `management_cli::localhost_names_are_pinned_to_this_machine`, `management_cli::help_and_usage_need_no_server`, `management_cli::commands_call_the_management_api` |

### 25.6 Custom roles (ROLE) and impersonation (IMP)

| Id | Requirement | Verification |
|---|---|---|
| REQ-ROLE-001 | A custom role shall belong to the tenant or one org, and shall import a set of built-in permissions of its scope (tenant: `admin`, `member`, `auditor`, `impersonator`; org: `owner`, `admin`, `member`, `impersonator`). It shall be assignable to users, service accounts and teams, and its grants shall take effect through ReBAC usersets (`<scope>#<perm>@role:<id>#assignee`). | T: `engine::custom_roles_import_impersonation_and_admin`, `http::custom_roles_and_impersonation`, `roles::role_lifecycle_and_assignees` |
| REQ-ROLE-002 | **If** a caller puts a permission into a role, or assigns a role, without holding every permission it grants on its scope (tenant administrators excepted), **then** the system shall respond 403. Role tuples shall be written only through the roles API. | T: `http::custom_roles_and_impersonation`, `roles::role_lifecycle_and_assignees`, `roles::impersonators_cannot_hand_out_impersonation` |
| REQ-IMP-001 | `impersonator` shall be a permission separate from `admin` on the platform, tenants and orgs: super admins shall always hold it on the platform; tenant and org administrators shall not hold it implicitly. Org-level impersonation shall apply to the org's descendants, tenant-level to every org of the tenant. | T: `engine::custom_roles_import_impersonation_and_admin` |
| REQ-IMP-002 | **When** an impersonator with a recently authenticated browser session starts an impersonation with a reason (3–500 characters) and a duration (≤ 240 minutes), the system shall issue a single-use ticket valid for 120 s on the target tenant's host, redeemable only while the impersonation itself is unexpired (so with a 1-minute duration it lasts 60 s, as the response's `ticket_expires_in` says), and redeeming it shall create a session for the target linked to the impersonation and keep the impersonator's own session for restoring. | T: `http::custom_roles_and_impersonation`, `impersonation::who_may_impersonate_whom` |
| REQ-IMP-003 | **If** the target is a super admin, the impersonator themself, inactive, or holds rights the impersonator does not (a tenant admin for a non-tenant-admin; a tenant-level impersonator or org admin for an org-level impersonator), or the caller is already impersonating, **then** the system shall refuse. | T: `http::custom_roles_and_impersonation`, `impersonation::who_may_impersonate_whom` |
| REQ-IMP-004 | While impersonating, the system shall refuse (403 `impersonation_restricted`) changes to credentials, MFA, passkeys, recovery codes, profile, consents, linked identities, other sessions, and the creation of tokens, secrets and tenants. | T: `http::custom_roles_and_impersonation`, `impersonation::tickets_restore_and_expiry` |
| REQ-IMP-005 | Tokens issued in an impersonation session shall carry an RFC 8693 `act` claim naming the impersonator and the impersonation id, and shall stop working when it ends. Every audit event recorded during it shall carry `impersonator_id`, and `impersonation.requested/started/ended` shall be recorded in both the target's and the impersonator's tenant, except that an expired ticket that was never redeemed records no `impersonation.ended` event (REQ-IMP-008). | T: `http::custom_roles_and_impersonation`, `impersonation::tickets_restore_and_expiry` |
| REQ-IMP-006 | **When** the impersonator stops, signs out, the session is revoked, a tenant administrator ends it, or it expires, the system shall end it, revoke its session and tokens, and restore the impersonator's own session where it still exists. An impersonation whose session was already purged shall still expire and record its end, and one ended concurrently (revoked while being stopped) shall record a single end. | T: `http::custom_roles_and_impersonation`, `impersonation::tickets_restore_and_expiry` |
| REQ-IMP-007 | The hosted UI shall show, on every page while impersonating, a banner that cannot be dismissed and a full-screen watermark naming the impersonator and the user, with the reason, the time left and a "Stop impersonating" action. | T (browser): `ui/e2e/admin.spec.ts` (impersonation banner) |
| REQ-IMP-008 | **If** a ticket is redeemed after the target became inactive or the impersonator's session ended, **then** the system shall refuse it and end the impersonation, recording `impersonation.ended` with the reason; an expired ticket that was never redeemed shall end without one. Stopping an impersonation shall be refused to a token issued through it (the browser session stops it and gets the impersonator's session back). | T: `impersonation::tickets_restore_and_expiry` |
| REQ-IMP-009 | Everyone shall be able to list the impersonations they performed or underwent; listing a tenant's impersonations shall require `can_view_audit`. Only the impersonator, or an administrator of the target's tenant, shall end an impersonation, and an impersonation of another tenant shall be not found. Platform impersonators shall be principals (users or service accounts) of the default tenant. | T: `impersonation::who_may_impersonate_whom` |

### 25.7 Privilege boundaries and abuse limits (PRIV)

| Id | Requirement | Verification |
|---|---|---|
| REQ-PRIV-001 | **If** an org-bound SCIM token changes the email, username, profile or state of a user, or deletes them, **then** the system shall refuse (403) unless every relationship of the user, followed through usersets, lies in the token's org subtree. Platform administrators shall never be manageable over SCIM. | T: `http::org_admins_cannot_take_over_accounts_outside_their_org` |
| REQ-PRIV-002 | **If** an org-scoped identity provider would sign in or link an account that has access outside that org (or is a platform administrator), **then** the login shall fail. Linking by email shall require a verified local address, and JIT provisioning shall refuse an email held by any account, verified or not. | T: `http::org_admins_cannot_take_over_accounts_outside_their_org` |
| REQ-PRIV-003 | Adding the `oauthz:api` scope to an app shall need tenant `can_manage`. Authorization requests for `oauthz:api` shall always need consent, and access tokens shall never act as super admin. | T: `http::org_admins_cannot_take_over_accounts_outside_their_org` |
| REQ-PRIV-004 | Sensitive self-service changes shall need a sign-in within 15 minutes (session or access-token `auth_time`) and shall be refused for personal access tokens. | T: `http::org_admins_cannot_take_over_accounts_outside_their_org` |
| REQ-PRIV-005 | Only super admins shall change the accounts (password, email, MFA, state, sessions, tokens, deletion) of platform administrators. | T: `http::org_admins_cannot_take_over_accounts_outside_their_org` |
| REQ-PRIV-006 | A PAT shall carry no scopes (the owner's full access), `read` (GET/HEAD and permission checks only) or `write`. **If** a `read` token makes any other request, **then** the system shall respond 403 `insufficient_scope`; unknown scopes shall be refused at creation. | T: `auth::tests::pat_scopes_narrow_access`, `http::pat_scopes_and_code_send_throttling` |
| REQ-PRIV-007 | The system shall send at most one code per destination per 30 s, 5 per 10 minutes per tenant and 20 per hour across tenants, serialized per destination. | T: `http::pat_scopes_and_code_send_throttling` |
| REQ-PRIV-008 | **Where** proxy headers are trusted, the client IP shall be the `X-Forwarded-For` entry `OAUTHZ_TRUSTED_PROXY_HOPS` places from the right. | T: `auth::tests::xff_takes_the_entry_written_by_the_trusted_proxy` |
| REQ-PRIV-009 | Custom CSS shall contain no markup, script, `url()`, `@import`, `image-set()` or backslash escapes (checked on save and on serve), and the hosted UI shall not apply it while impersonating. | T: `branding::tests::layering` |
| REQ-PRIV-010 | **If** an account is locked, **then** a credential step shall answer exactly like a wrong credential (after the same hashing work) and shall not extend the lock; a code sent to a login name shall be checked against the lock once it names the account. Passkey steps shall be neither blocked by nor counted towards the lock. The flow attempt budget shall be counted atomically. | T: `http::mfa_otp_recovery_lockout_and_session_api`, `flows::attempt_budget_and_lock` |
| REQ-PRIV-011 | Only confidential clients shall introspect tokens, and introspection shall not return profile claims. | T: `http::oauth_authorization_code_flow_end_to_end` |
| REQ-PRIV-012 | **Where** a tenant sets `session_idle_timeout_secs`, a session unused for that long shall end. Access, ID and refresh token lifetimes shall follow the tenant's settings within fixed bounds. | T: `http::session_idle_timeout_and_token_lifetimes` |
| REQ-PRIV-013 | Every audit event shall carry `prev_hash` and `hash` chaining it to the previous event of its tenant. `GET /api/v1/audit/verify` shall report events whose content or link no longer matches, and `GET /api/v1/audit/export` shall stream the events with their hashes. | T: `http::audit_chain_detects_tampering_and_exports` |
| REQ-PRIV-014 | **When** a user's management-API request reaches an object owned by an org, the system shall require that org's effective membership policy to be met by the credential (session events for sessions and access tokens; hard requirements only for org-scoped PATs; nothing for unscoped PATs), unless the user administers the tenant. Otherwise it shall respond 403 `org_policy_unmet`. | T: `http::org_policy_applies_to_management_api` |
| REQ-PRIV-015 | The client IP shall be read from all `X-Forwarded-For` lines joined in order. | T: `http::org_policy_applies_to_management_api` |
| REQ-PRIV-016 | On https deployments, session cookies shall use the `__Host-` prefix and flow cookies the `__Secure-` prefix, and only the prefixed names shall be read. | T: every `http::` test (cookie names) |
| REQ-PRIV-017 | **Unless** private outbound targets are allowed, outbound calls (webhooks, IdPs, HTTP email/SMS, back-channel logout) shall use https. | T: `outbound::tests::urls_and_hosts`; R: `outbound::check_url` |
| REQ-PRIV-018 | On https deployments, the `log` email/SMS provider shall be refused at start-up, when configured for a tenant, and at delivery, unless `OAUTHZ_ALLOW_LOG_PROVIDER` is set. | T: `tenant::public_deployments_refuse_the_log_provider`; R: `init`, `api::tenant::put_provider`, `providers` |
| REQ-PRIV-019 | **When** an authorization request has `prompt=consent`, the system shall ask for consent even if the scopes were granted before, and approving it shall complete the flow with an authorization code. | T: `http::consent_and_self_registration`, `flows::consent_decisions` |
| REQ-PRIV-020 | **Where** a tenant sets `passkey_rp_id` (its own host or a verified domain), passkeys shall bind to it on all of the tenant's hosts, and `https://{rp_id}/.well-known/webauthn` shall list the tenant's origins. | T: `http::shared_passkey_rp_id_publishes_related_origins` |

### 25.8 Account lifecycle, secrets and lists (ACCT)

| Id | Requirement | Verification |
|---|---|---|
| REQ-ACCT-001 | **When** a user asks to reset a forgotten password, the system shall email a recovery code to the account's verified address (and send nothing, with the same answer, for unknown accounts); a valid code and a password meeting the policy shall set the password, end every session and refresh token, and clear the lock. A code shall work once. | T: `http::password_policy_reset_and_invitations`, `ui/e2e/console.spec.ts` |
| REQ-ACCT-002 | **When** an administrator invites an active user with an email address, the system shall email a single-use link valid for 7 days (revoking earlier invitations); accepting it with a password meeting the policy shall set the password and verify the email. A refused password shall not use up the invitation. | T: `http::password_policy_reset_and_invitations`, `ui/e2e/console.spec.ts` |
| REQ-ACCT-003 | New passwords (admin, self-service, registration, reset, invitation) shall meet the tenant's minimum length and, **where** `password_check_breached` is set, shall not appear in the breached-password range API (k-anonymity: only a 5-character hash prefix is sent; padded responses; failing open when the API is unreachable). | T: `http::password_policy_reset_and_invitations`, `passwords::breach_check_fails_open`, `password` unit tests |
| REQ-ACCT-004 | The master key shall be a keyring (`OAUTHZ_MASTER_KEYS`, newest first): the first key seals, every key opens what it sealed, and `oauthz rekey` shall re-seal every secret at rest under the first key in one transaction. Keys derived for OTP and recovery-code hashing shall come from a secret stored sealed in the database, so they survive rotation. | T: `http::master_key_rotation_reseals_secrets`, `crypto::tests::rotation`, `http::master_key_rotation_reseals_secrets` |
| REQ-ACCT-005 | Secret settings (`DATABASE_URL`, `REDIS_URL`, master keys, provider JSON, metrics token) shall also be readable from `<NAME>_FILE`. | R: `Config::from_env` |
| REQ-ACCT-006 | List endpoints for orgs, projects, apps, members, teams, service accounts and tenants shall return at most `limit` rows (default 100, at most 500) after the `after` cursor in id order, with `next` set only when another page exists; permission-filtered lists shall page over the rows the caller may see. | T: `http::list_endpoints_paginate_with_cursors` |
| REQ-ACCT-007 | Open redirects through `return_to`, flow steps without the flow's binding cookie, codes redeemed by another client, forged or re-signed tokens and injection through query parameters shall all fail. | T: `http::attacks_are_refused` |
| REQ-ACCT-008 | Self-service credential changes (password, TOTP, passkeys, recovery codes, removing a credential, unlinking a provider) shall need a recent sign-in (15 minutes): from the session's newest authentication step, or an access token's `auth_time`; personal access tokens shall be refused (403). Changing the password shall need the current one, when there is one, and end the user's other sessions. Recovery codes shall be issued with the first second factor and removed with the last. The last passkey, or the last linked provider, of an account without a password, another passkey, another provider or a verified email shall not be removable. | T: `me::password_and_recent_sign_in`, `me::credentials_and_passkeys`, `me::sessions_consents_and_identities`, `me::access_tokens_carry_their_sign_in_time` |

### 25.9 Advanced OAuth protocols (PKJ, DPOP, PAR, JAR, DEV, TX, FCL)

All verified by `http::advanced_oauth_protocols` unless stated otherwise.

| Id | Requirement | Verification |
|---|---|---|
| REQ-PKJ-001 | **When** a client authenticates with `private_key_jwt` (RFC 7523), the system shall accept the assertion only if it is signed by a key in the app's registered JWK set, `iss` = `sub` = the client id, `aud` is the token, PAR, introspection, revocation or device endpoint URL (or the issuer), it lives at most 5 minutes, and its `jti` has not been used before. | T: `http::advanced_oauth_protocols`, `proof::tests::client_assertions` |
| REQ-PKJ-002 | App registration shall refuse `private_key_jwt` and `require_signed_request_object` without a JWK set holding a signing key (a key without `x5c`), JWK sets with private key material, keys without `kid` or with more than 10 keys, and authentication methods that do not suit the client type. | T: `apps::registration_and_update_rules`, `mtls::mtls_settings_are_checked` |
| REQ-PKJ-003 | Client keys shall be post-quantum: app registration and updates shall accept only public ML-DSA (FIPS 204) keys in the AKP form (`kty` `AKP`, `alg` `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`, `pub` the raw public key of that parameter set's length) and refuse every other key (RSA, EC, OKP, symmetric) whatever its size. **If** a client assertion or DPoP proof is signed with any other algorithm (`RS256`, `ES256`, `EdDSA`, `HS*`, `none`, …) or key, **then** the system shall refuse it (`invalid_client`, `invalid_dpop_proof`). Discovery shall advertise only the ML-DSA algorithms for client signatures. | T: `apps::registration_and_update_rules`, `http::advanced_oauth_protocols`, `pq::tests::only_public_ml_dsa_keys_pass`, `proof::tests::classical_client_assertions_are_refused`, `proof::tests::classical_dpop_proofs_are_refused` |
| REQ-DPOP-001 | **When** a token request carries a valid `DPoP` proof (RFC 9449: `typ` `dpop+jwt`, an ML-DSA `alg`, a public ML-DSA `jwk` (REQ-PKJ-003), `htm`/`htu` of the request, `iat` within 5 minutes, an unused `jti`), the system shall bind the access token to the key (`cnf.jkt`) and answer `token_type` `DPoP`. An invalid proof shall be refused with `invalid_dpop_proof`. | T: `http::advanced_oauth_protocols`, `proof::tests::dpop_proofs` |
| REQ-DPOP-002 | **Where** an app requires DPoP, token requests without a proof shall be refused with `invalid_dpop_proof`. | T: `http::advanced_oauth_protocols` |
| REQ-DPOP-003 | Refresh tokens issued to public clients with a proof shall be bound to its key; **if** a refresh request does not prove the same key, **then** the system shall refuse it before rotating, so a stolen token cannot burn the family. Confidential clients' refresh tokens are not bound (they authenticate). | T: `http::advanced_oauth_protocols` |
| REQ-DPOP-004 | UserInfo and the management API shall accept a bound access token only with the `DPoP` scheme and a fresh, single-use proof for that request whose key matches `cnf.jkt` and whose `ath` matches the token; they shall refuse the `Bearer` scheme for bound tokens and the `DPoP` scheme for unbound tokens and PATs. Introspection shall report `token_type` `DPoP` and `cnf`. | T: `http::advanced_oauth_protocols` |
| REQ-DPOP-006 | **Where** `OAUTHZ_DPOP_NONCE` is on, every DPoP proof at the token, PAR, userinfo and management API endpoints shall carry a server nonce. A missing or unknown nonce shall be refused before the proof's `jti` is spent: with `use_dpop_nonce` at the token and PAR endpoints, and with 401 and `WWW-Authenticate: DPoP error="use_dpop_nonce"` at resources. Every response to a request with a proof shall carry the current nonce in `DPoP-Nonce`. Nonces shall be stateless (an HMAC of the tenant and a 5-minute window under a key derived from the deployment secret, so all replicas agree), and those of the current and previous windows shall be accepted. | T: `http::dpop_server_nonces` |
| REQ-PAR-001 | `/oauth/par` (RFC 9126) shall authenticate the client, refuse unregistered redirect URIs, `request_uri` parameters, request objects that fail REQ-JAR-001 and repeated parameters, and return a `request_uri` valid for 60 seconds. The authorization endpoint shall accept it once, only with the client id that pushed it, and apply all its usual checks to the pushed parameters. | T: `http::advanced_oauth_protocols`, `authorize::pushed_request_refusals` |
| REQ-PAR-002 | **Where** an app requires pushed authorization requests, the authorization endpoint shall refuse requests that do not come from `/oauth/par` with `invalid_request`. | T: `http::advanced_oauth_protocols` |
| REQ-JAR-001 | **When** an authorization request carries a request object (RFC 9101) in `request`, at `/oauth/authorize` (with `client_id` in the query) or at `/oauth/par`, the system shall accept it only if it is a JWS signed with ML-DSA (REQ-PKJ-003) by a key in the app's registered JWK set, its `typ`, if present, is `oauth-authz-req+jwt`, `iss` and `client_id` are the client id, `aud` is or contains the issuer, it has an `exp`, is not expired or not yet valid, and lives at most an hour (from `nbf`, else `iat`, else now), and it holds neither `request` nor `request_uri`. Unsigned, encrypted and classically signed objects shall be refused with `invalid_request_object`. Only the object's parameters shall be used; other query or form parameters (besides client authentication at `/oauth/par`) shall be ignored. `request` together with `request_uri` shall be refused. Request objects by reference shall not be fetched. Discovery shall advertise `request_parameter_supported`, the ML-DSA algorithms in `request_object_signing_alg_values_supported`, and `request_uri_parameter_supported` false. | T: `jar::signed_request_objects`, `proof::tests::request_objects`, `authorize::authorization_requests`, `authorize::pushed_request_refusals` |
| REQ-JAR-002 | **Where** an app requires signed request objects (`require_signed_request_object`, which needs a registered JWK set), the authorization endpoint shall refuse requests that did not come in a request object, by value or pushed, with `invalid_request`, and `/oauth/par` shall refuse plain pushed requests. A plain pushed request shall never pass for a signed one. | T: `jar::signed_request_objects` |
| REQ-DPOP-005 | **When** an authorization request carries `dpop_jkt`, or its pushed request carried a valid DPoP proof (whose thumbprint then becomes `dpop_jkt`; a different explicit `dpop_jkt` is refused), the code shall be bound to that key, and redeeming it shall require a proof of the same key (`invalid_dpop_proof` otherwise). A malformed `dpop_jkt` shall be refused. | T: `http::advanced_oauth_protocols` |
| REQ-DEV-001 | `/oauth/device_authorization` (RFC 8628) shall issue a device code and an 8-letter user code (20-letter alphabet without vowels) valid for 10 minutes with a 5-second interval. Polling shall answer `authorization_pending`, `slow_down` (widening the interval by 5 seconds), `access_denied`, `expired_token`, or tokens exactly once; an approval whose user has since left the code's organization shall answer `invalid_grant`. `oauthz:api` shall not be requestable. | T: `http::advanced_oauth_protocols`, `device::device_grant_edges`; T (browser): `ui/e2e/console.spec.ts` |
| REQ-DEV-002 | Approving a user code shall require the hosted UI session with the CSRF header and enforce the same rules as an authorization request (active account, the app's org restriction, org membership and the org's policy); it shall be refused while impersonating, recorded as `user.device_authorization_decided`, and user-code lookups shall draw from a tight rate-limit bucket. | T: `http::advanced_oauth_protocols`, `device::device_grant_edges`; T (browser): `ui/e2e/console.spec.ts`; R: `hardening::bucket` |
| REQ-TX-001 | Token exchange (RFC 8693) shall be available to confidential clients only, for a live, unbound user access token issued to or for the exchanging client; the result shall have the same or fewer scopes, an optional target (`audience`, an app of the tenant, or `resource`, per REQ-RES-001, but not both: `invalid_target`), no ID or refresh token, the original subject, session, org and actor, and an expiry no later than the subject token's. Other token types shall be refused. | T: `http::advanced_oauth_protocols`, `token::token_exchange_refusals` |
| REQ-TX-002 | **When** a token exchange carries an `actor_token` (with `actor_token_type` access token; one without the other is `invalid_request`), the actor token shall be a live, unbound access token of the tenant issued to or for the exchanging client, without an `act` claim of its own, and with a subject other than the subject token's; the result shall carry a nested `act` claim `{"sub", "client_id", "act": <the subject token's act>}`, expire no later than either token, and the `token.issued` event shall name the actor. An impersonation `act` nested under a delegation shall still end the token with the impersonation (REQ-IMP-006). | T: `http::advanced_oauth_protocols`, `token::token_exchange_refusals`, `impersonation::act_tests` (unit) |
| REQ-RES-001 | An app may register one `resource_uri` (an absolute https URI without a fragment, unique in the tenant). **When** a token request (authorization code, refresh, client credentials or token exchange) carries `resource` (RFC 8707), the system shall issue an access token whose `aud` is that URI if it is a registered resource indicator, and refuse it with `invalid_target` otherwise. The authorization endpoint ignores `resource`. | T: `http::advanced_oauth_protocols` |
| REQ-FCL-001 | **When** a browser session that signed in to apps with a front-channel logout URI logs out at `/oauth/logout`, the system shall return a page loading each URI with `iss` and `sid` in a hidden iframe, with a CSP whose `frame-src` lists only those origins and no script, then continue to the post-logout redirect. | T: `http::advanced_oauth_protocols` |
| REQ-FCL-002 | The hosted UI shall sign out with a top-level form POST to `/login/logout`, accepted only from the tenant's own origin (`Sec-Fetch-Site: same-origin`, or a matching `Origin`), and answered with the same front-channel logout page as REQ-FCL-001 continuing to `/ui/`, or a redirect to `/ui/` when no app has a front-channel URI. Fetch calls with the CSRF header still get 204. | T: `http::advanced_oauth_protocols`; T (browser): sign-out in `ui/e2e/console.spec.ts` |
| REQ-BCL-001 | **When** a session ends by logout, hosted UI sign-out, the end of an impersonation other than its expiry, a password change (the user's other sessions), or an administrator or SCIM revoking it, the system shall POST a logout token (`typ` `logout+jwt`; `iss`, `aud`, `iat`, `exp`, `jti`, `sub`, `sid` and the back-channel logout event, no `nonce`) to the back-channel logout URI of every app the session signed in to, once, without waiting, and only where the outbound policy allows the URI; a failure shall be logged with the URI's origin only (no userinfo, path or query, where a credential may be). | T: `logout::apps_get_a_logout_token`, `logout::refused_endpoints_get_nothing`, `logout::a_password_change_logs_out_the_other_sessions`; R: `oauth::backchannel_logout`, `oauth::notify_logouts` |

### 25.10 SAML 2.0 identity providers (SAML)

Core checks are verified by `saml::tests` in `oauthz-authn`, against fixtures signed
independently with libxml2's exclusive C14N and Python `cryptography`
(`scripts/saml-fixtures.py`); the flows by `http::saml_sign_in` and
`http::saml_encryption_and_single_logout`.

| Id | Requirement | Verification |
|---|---|---|
| REQ-SAML-001 | **Where** a SAML 2.0 IdP is configured, the login flow shall offer it like any other IdP and send the browser to its HTTP-Redirect SSO endpoint with an AuthnRequest whose ID and a random RelayState are stored (hashed, single use, 10 minutes) and bound to the login flow. | T: `http::saml_sign_in`, `saml::tests` (authn) |
| REQ-SAML-002 | An IdP shall be configured with its entityID, an https SSO URL and 1–5 signing certificates (RSA ≥ 2048 or EC P-256), entered directly or read from IdP metadata, which is not stored. The SP metadata (entityID `{issuer}/login/saml/{idp}`, ACS `{issuer}/login/saml/acs`) shall be published per IdP. | T: `http::saml_sign_in`, `saml::tests` (authn) |
| REQ-SAML-003 | The ACS shall parse responses without DTDs (no entity expansion or external entities), up to 256 KiB, and accept only a `samlp:Response` holding exactly one `saml:Assertion` or `saml:EncryptedAssertion` as a direct child, with no duplicate IDs; encrypted NameIDs and attributes shall be refused. | T: `http::saml_sign_in`, `http::saml_encryption_and_single_logout`, `saml::tests`, `saml::sp::tests` (authn) |
| REQ-SAML-004 | Every signature on the Response or the Assertion shall verify, and at least one shall exist: an enveloped signature directly inside the element it signs, exclusive C14N, exactly one Reference to that element's ID, transforms limited to enveloped-signature then exclusive C14N, SHA-256/512 digests, RSA-SHA256/512 or ECDSA-SHA256 (SHA-1 refused), with a configured certificate's key and never one from `KeyInfo`. Values shall be read only from the verified elements, as whole text (comments do not truncate them). | T: `http::saml_sign_in`, `saml::tests` (authn) |
| REQ-SAML-005 | The response shall have status Success; Destination (when present) the ACS URL; Issuer the IdP entityID; InResponseTo the stored request ID; the assertion an audience restriction naming the SP entityID, valid Conditions and a bearer SubjectConfirmation for the ACS URL and request, each within 60 seconds of clock skew; a transient NameID shall not be used as the subject. | T: `http::saml_sign_in`, `saml::tests` (authn) |
| REQ-SAML-006 | Each assertion ID shall be accepted once per IdP until it expires. The ACS (a cross-site POST without cookies) shall store the verified identity behind a second single-use token and redirect to `/login/saml/continue`, which completes the flow only in the browser holding the flow cookie, with the same account resolution, linking, JIT, email-domain and org-confinement rules as other IdPs. Email addresses count as verified only where the IdP is configured to be trusted for them. IdP-initiated sign-in (no RelayState) shall be refused: an unsolicited response cannot be bound to a sign-in the browser started (login CSRF), so users start from the IdP's link to the application, which starts an SP-initiated sign-in. | T: `http::saml_sign_in`, `saml::tests` (authn) |
| REQ-SAML-007 | Each SAML IdP shall have its own SP key pair (RSA-2048 and a self-signed certificate), generated on first use and stored sealed, published in the SP metadata for signing and encryption (`AuthnRequestsSigned="true"`). Every AuthnRequest, LogoutRequest and LogoutResponse sent with the HTTP-Redirect binding shall be signed with RSA-SHA256 over `SAMLRequest`/`SAMLResponse`, `RelayState` and `SigAlg` as sent. | T: `http::saml_encryption_and_single_logout`, `saml::tests`, `saml::sp::tests` (authn) |
| REQ-SAML-008 | **When** the response holds an `EncryptedAssertion`, the ACS shall verify the response signature (if any) over the encrypted form, decrypt the assertion with the SP key and validate it as REQ-SAML-003 … 006 require, the decrypted content standing exactly where the encrypted element stood (one element, nothing around it). Key transport shall be RSA-OAEP (`rsa-oaep-mgf1p`, or XML-Enc 1.1 `rsa-oaep` with SHA-1/256/512 and matching MGF1); RSA PKCS#1 v1.5 shall be refused. Content encryption shall be AES-GCM (128/256) or AES-CBC (128/192/256). Every decryption failure shall give the same error. | T: `http::saml_encryption_and_single_logout`, `saml::tests`, `saml::sp::tests` (authn) |
| REQ-SAML-009 | **Where** the IdP has an HTTP-Redirect Single Logout URL (from its metadata or configured), signing out of a session that signed in through it (hosted UI sign-out or RP-initiated logout) shall end the local session first, then send the browser to the IdP with a signed LogoutRequest naming the NameID and SessionIndex of that sign-in, under a random single-use RelayState (10 minutes); the IdP's LogoutResponse at `/login/saml/{idp}/slo` (signature verified when present; InResponseTo the request ID) shall continue to where the sign-out was going. | T: `http::saml_encryption_and_single_logout`, `saml::tests`, `saml::sp::tests` (authn) |
| REQ-SAML-010 | A LogoutRequest from the IdP at `/login/saml/{idp}/slo` shall carry a valid query signature with a configured IdP certificate, name the IdP as Issuer and this URL as Destination (when present), be within its validity, and be accepted once. It shall end every live session of that NameID from that IdP (only those with a listed SessionIndex, when any is listed), with back-channel and front-channel logout of their apps and the browser's cookie cleared when its session is among them, and answer with a signed LogoutResponse (Success, or PartialLogout when a session could not be ended) to the IdP's Single Logout URL, echoing the RelayState. | T: `http::saml_encryption_and_single_logout`, `saml::tests`, `saml::sp::tests` (authn) |
| REQ-SAML-011 | Single Logout shall fail safely. **If** the pending sign-out cannot be stored, **then** hosted sign-out shall still end the local session and skip the IdP. A LogoutResponse without RelayState, or one whose RelayState is unknown, spent or expired, shall get 400; one with a non-Success status shall still continue (the local sign-out stands). **If** storage fails while the request is checked or its sessions are listed, **then** the system shall respond 500. A session that cannot be ended shall make the answer PartialLogout; the browser's cookie shall be cleared only if the browser's own session was ended, and kept if that session could not be; a session that cannot be read once listed is skipped (it may already have ended) without changing the answer. An IdP with an unusable certificate, Single Logout URL or SP key shall get 502 or 500, and one with no Single Logout URL shall leave the user on a signed-out page. Apps with front-channel logout shall get the front-channel page, which clears the browser's cookie only when its own session ended. Unknown IdPs shall get 404. | T: `http::saml_encryption_and_single_logout` |
| REQ-SAML-012 | **Where** the TLS policy is post-quantum strict, the system shall refuse an encrypted assertion whose content key is shorter than 256 bits (`aes128-gcm`, `aes128-cbc`, `aes192-cbc`) and leave `aes128-gcm` out of the encryption methods in its SP metadata. | T: unit `saml::tests::strict_policy_accepts_only_256_bit_content_keys`, `saml::tests` (metadata) |

### 25.11 Sign-in risk (RISK)

| ID | Requirement | Verification |
|---|---|---|
| REQ-RISK-001 | The system shall score each identified sign-in 40 points for a device (device cookie) none of the user's known devices has, 30 for a network (IPv4 /24, IPv6 /48) none of them last used, and 10 per failed sign-in since the last success up to 30; a user with no known device shall score nothing for device and network. | K: `logic::risk::proofs::score_bounded_and_monotone`; T: `logic::risk::tests::scores`, `risk::risky_sign_ins_step_up_or_are_blocked` |
| REQ-RISK-002 | **When** a sign-in's score reaches the tenant's `risk.threshold` (1–100), the system shall apply `risk.action`: `allow` changes nothing, `mfa` asks for a second factor the user already has (never enrollment, which would let whoever signs in enroll their own), and `block` denies the sign-in and audits `session.login_failed` with reason `risk_blocked`. Below the threshold the sign-in shall proceed as without the policy. | K: `logic::risk::proofs::decide_gated`; T: `risk::risky_sign_ins_step_up_or_are_blocked` |
| REQ-RISK-003 | **When** a sign-in completes, the system shall record the browser as a known device of the user (setting a random, 400-day, HttpOnly device cookie where none was sent and storing only its hash), audit `user.device_added` for a new device, and add `risk_score` and `new_device` to the `session.login_succeeded` event. | T: `risk::known_devices_and_new_sign_in_emails` |
| REQ-RISK-004 | **Where** `risk.notify_new_device` is set, **when** a user with a verified email and at least one other known device signs in from a new device, the system shall email them the time, browser and network; a failing mail provider shall not fail the sign-in. | T: `risk::known_devices_and_new_sign_in_emails` |
| REQ-RISK-005 | The system shall let a user list their known devices (`GET /api/v1/me/devices`, never the cookie hash) and remove one (`DELETE /api/v1/me/devices/{id}`, audited `user.device_removed`), and answer 404 for another user's device. | T: `risk::known_devices_and_new_sign_in_emails` |

### 25.12 Sign-in analytics (ANA)

| ID | Requirement | Verification |
|---|---|---|
| REQ-ANA-001 | The system shall answer `GET /api/v1/analytics/sign-ins?days=N` (1–366, default 30) for principals with `can_view_audit` on the tenant, counting only that tenant's `session.login_succeeded` and `session.login_failed` audit events from UTC midnight `N-1` days ago: successful and failed sign-ins, the success rate, sign-ins with two or more distinct factors, distinct users and those who used a second factor (MFA adoption), each method (`amr`) once per sign-in, failure reasons, and a day-by-day series with every day present. Step-up re-authentications shall be counted apart and left out of the other figures, as shall failed ones, and a rate with nothing to divide by shall be `null`. All figures shall come from one snapshot of the log. | T: `analytics::sign_in_figures_come_from_the_audit_log`, unit `analytics::tests::rates_need_something_to_divide_by` |
| REQ-ANA-004 | The system shall mark every `session.login_failed` event with `step_up`, true when the flow re-verifies an existing session, as `session.login_succeeded` events are. | T: `flows::*` (re-verifying a session) |
| REQ-ANA-002 | **If** `days` is not a whole number from 1 to 366, **then** the system shall answer 400; without a credential 401, and without `can_view_audit` on the tenant 403. | T: `analytics::sign_in_figures_come_from_the_audit_log` |
| REQ-ANA-003 | The console shall show the figures as tiles, a daily chart of successful and failed sign-ins with a legend, per-day tooltips and a table view, and method and failure-reason tables, over a 7, 30 or 90 day window. | T (browser): `ui/e2e/console.spec.ts` (sign-in analytics) |

### 25.13 Dynamic client registration (DCR)

| ID | Requirement | Verification |
|---|---|---|
| REQ-DCR-001 | The system shall let principals with `can_edit` on a project create (`name`, optional `expires_in` of 1 s to 366 days and `max_uses` of at least 1), list and revoke initial access tokens for it under `/api/v1/projects/{id}/registration-tokens` and `/api/v1/registration-tokens/{id}`, show a token's secret (`oaz_iat_…`) once and store it hashed, audit `registration.token_created` and `registration.token_revoked`, refuse impersonators creating one, answer 403 to anyone else and 404 for another tenant's token. | T: `registration::initial_access_tokens_are_managed_per_project`, `impersonation::tickets_restore_and_expiry` |
| REQ-DCR-002 | **When** `POST /oauth/register` presents a live initial access token of the tenant as a Bearer token (not revoked, not expired, uses left), the system shall create an app in the token's project from the RFC 7591 metadata under the console's rules, spend one use of the token in the same transaction, audit `app.created` with the token as the actor's credential, and answer 201 with the client information: `client_id`, `client_id_issued_at`, the `client_secret` with `client_secret_expires_at` 0 for confidential clients, a `registration_access_token` (`oaz_rat_…`, stored hashed) and the `registration_client_uri`. Discovery shall advertise the endpoint as `registration_endpoint`. | T: `registration::registration_creates_apps_under_the_console_rules` |
| REQ-DCR-003 | The system shall map metadata onto the client type: `token_endpoint_auth_method` `none` gives a native app with `application_type: native`, a device client when only the device grant is asked for, and a single-page app otherwise; an authenticating client is a service when it only uses `client_credentials`, otherwise a web app. Omitted grant types and authentication method shall default to `authorization_code` and `client_secret_basic`; metadata oauthz does not store shall be ignored. | T: `registration::registration_creates_apps_under_the_console_rules` |
| REQ-DCR-004 | **If** registration metadata is not a JSON object, carries a software statement or `jwks_uri`, asks for a response type other than `code` (or `code` without the `authorization_code` grant), a native client that authenticates, an unknown `application_type`, an invalid logout or post-logout URI, an invalid scope or the `oauthz:api` scope, or breaks a rule the console enforces, **then** the system shall answer 400 `invalid_client_metadata`; an invalid redirect URI shall be 400 `invalid_redirect_uri`. Neither shall spend a use of the token. | T: `registration::registration_creates_apps_under_the_console_rules`, `registration::initial_access_tokens_expire_run_out_and_stay_in_their_tenant` |
| REQ-DCR-005 | **If** the initial access token is missing, unknown, of another tenant, revoked, expired or used up, **then** the system shall answer 401 `invalid_token` with a `Bearer` challenge. Revoking a token shall leave the apps it registered. A storage failure shall be a 500 `server_error` and spend no use. | T: `registration::initial_access_tokens_expire_run_out_and_stay_in_their_tenant` |
| REQ-DCR-006 | **When** a request to `/oauth/register/{client_id}` presents that client's registration access token, the system shall return the client's metadata (`GET`, without its secret), replace it (`PUT`, with omitted fields reset to their defaults, audited `app.updated` with the app as the actor) or delete the app (`DELETE`, 204). A `PUT` shall carry the client's `client_id`, a `client_secret` only if it matches, and shall not switch the client between public and confidential or native and web; otherwise 400 `invalid_client_metadata`. | T: `registration::registered_clients_are_managed_with_their_registration_access_token` |
| REQ-DCR-007 | **If** the registration access token is missing or wrong, the client is unknown, deleted, of another tenant or was created in the console, **then** the system shall answer 401 `invalid_token` alike. | T: `registration::registered_clients_are_managed_with_their_registration_access_token`, `registration::initial_access_tokens_expire_run_out_and_stay_in_their_tenant` |
| REQ-DCR-008 | The console shall let project editors create initial access tokens (showing the secret once), list them with their uses and expiry, and revoke them. | T (browser): `ui/e2e/console.spec.ts` (registration tokens) |

### 25.14 Rich authorization requests (RAR)

| ID | Requirement | Verification |
|---|---|---|
| REQ-RAR-001 | The system shall let tenant administrators declare `authorization_details_types` in the tenant settings (at most 32, each with a distinct `type` of 1–200 visible ASCII characters, a 1–500 character `description`, and at most 64 `actions`, `locations` and extra `fields` each, `fields` naming no common member), refusing others with 400, and let app editors list the types an app may request (`authorization_details_types`, at most 32 distinct valid names, audited with `app.updated`), also in dynamic client registration, where only declared types are accepted (else 400 `invalid_client_metadata`). Discovery shall advertise the declared types as `authorization_details_types_supported` (none if the settings cannot be read). | T: `rar::declarations`, `rar::dynamic_registration`, `rar::refusals`, unit `settings::tests::authorization_detail_types` |
| REQ-RAR-002 | **When** an authorization request (by query, pushed or in a signed request object, where it is a JSON array) carries `authorization_details`, the system shall accept it only as a JSON array of 1 to 10 objects, at most 8 KiB, each with a `type` both declared by the tenant and listed by the client, string arrays for `locations`, `actions`, `datatypes` and `privileges`, a string `identifier`, `actions` and `locations` among those the type declares (if it declares any) and no other member than the type's `fields`; otherwise it shall redirect with `invalid_authorization_details` (a pushed request is refused at `/oauth/par`). | T: `rar::refusals`, `rar::pushed_and_signed_requests`, `rar::declarations`, unit `oauth::rar::tests::*` |
| REQ-RAR-003 | **When** an authorization request carries `authorization_details`, the system shall ask the user for consent on every such request, signed in or not, listing each detail with its type's description (hosted UI and built-in page), shall answer `consent_required` to `prompt=none`, and shall audit the details with `user.consent_granted`. | T: `rar::consent_every_time`, `rar::authorization_code_and_refresh`; T (browser): `ui/e2e/console.spec.ts` (authorization details) |
| REQ-RAR-004 | **When** a code or refresh token with authorization details is redeemed, the system shall put the details in the access token's `authorization_details` claim (protected from Actions) and the token response; a token request's `authorization_details` shall narrow them to a non-empty subset of those granted (each detail exactly as granted), else 400 `invalid_authorization_details` without spending the code or rotating the refresh token. The refresh token shall keep the whole grant, and introspection shall report a refresh token's grant and an access token's details. | T: `rar::authorization_code_and_refresh` |
| REQ-RAR-005 | **When** a client credentials request carries `authorization_details`, the system shall check them as at the authorization endpoint and put them in the token; the device grant, its device authorization request and token exchange shall refuse them with `invalid_authorization_details`. | T: `rar::client_credentials`, `rar::refusals` |

### 25.15 Setup links (SETUP)

| ID | Requirement | Verification |
|---|---|---|
| REQ-SETUP-001 | The system shall let principals with `can_manage` on an org create (`name` of 1–200 characters, `sso` and `scim` defaulting to true but not both false, optional `expires_in` of one hour to 30 days, default 7 days), list and revoke setup links under `/api/v1/orgs/{id}/setup-links` and `/api/v1/setup-links/{id}`, show the link's token (`oaz_setup_…`) once, inside a hosted UI URL's fragment, and store it hashed, audit `setup.link_created` and `setup.link_revoked`, refuse impersonators creating one, answer 403 to anyone else (other members, another org's admins) and 404 for another tenant's org or link. Revoking a revoked link shall be 404. | T: `setup_links::org_admins_create_list_and_revoke_setup_links`, `impersonation::tickets_restore_and_expiry` |
| REQ-SETUP-002 | **When** a request to `/setup` presents a live setup link of the tenant as a Bearer token (not revoked, not expired), the system shall record its use and answer with no-store: `GET /setup` returns the org, the link's expiry and permissions, and, where allowed, the identity provider kinds offered, the service-provider values to enter at the IdP (SAML entity ID, ACS and metadata URLs, OIDC redirect URI, all under the public routes), the org's IdP configured through the link, the SCIM base URL and the link's SCIM tokens. **If** the token is missing, unknown, of another tenant, revoked or expired, **then** the system shall answer 401 alike. | T: `setup_links::only_live_setup_links_are_accepted`, `setup_links::a_setup_link_configures_the_orgs_identity_provider` |
| REQ-SETUP-003 | **When** a link that allows SSO puts an identity provider (`PUT /setup/idp`, kind `saml`, `oidc`, `microsoft`, `google`, `okta`, `onelogin` or `auth0`), the system shall validate it under the console's rules and create the org's IdP under the id reserved for the link (201) or replace it (200), keep the stored client secret when none is sent, remove it when an empty one is sent and seal a new one, audit `idp.created` / `idp.updated` with the link as the actor's credential, and let `DELETE /setup/idp` remove it (404 when there is none). The IdP shall be owned by the org and so only sign in accounts confined to the org. **If** the link does not allow SSO, **then** these requests shall be 403. | T: `setup_links::a_setup_link_configures_the_orgs_identity_provider` |
| REQ-SETUP-004 | **When** a link that allows SCIM creates a SCIM token (`POST /setup/scim-tokens`), the system shall create a token bound to the link's org, show it once with the SCIM base URL, and record the link on it; the link shall list and revoke (`DELETE /setup/scim-tokens/{id}`) only the tokens it created (else 404). **If** the link does not allow SCIM, **then** these requests shall be 403. Revoking or expiring the link shall leave what it configured. | T: `setup_links::a_setup_link_creates_the_orgs_scim_tokens` |
| REQ-SETUP-005 | The console shall let org admins create setup links (showing the URL once), list them with their status and revoke them; the hosted UI page `/ui/setup` shall read the token from the URL fragment and let the holder configure the IdP and create and revoke SCIM tokens. | T (browser): `ui/e2e/console.spec.ts` (setup link) |

### 25.16 Client libraries: TypeScript SDK (SDK) and Terraform provider (TF)

| ID | Requirement | Verification |
|---|---|---|
| REQ-SDK-001 | The TypeScript SDK shall have one operation for each operation of `openapi.json`, named after its `operationId` in camelCase, with its method, path and success status, and the types of its path and query parameters, request body and response; **if** the generated table differs from what `scripts/gen-sdk.py` produces, **then** CI shall fail. | T (Node): `sdk/typescript/test/client.test.ts` (operations), `test/types.test.ts` (`npm run typecheck`); CI: `gen-sdk.py --check` |
| REQ-SDK-002 | **When** an operation is called, the SDK shall send its method to the base URL (keeping a path prefix) and its path, with path parameters encoded (refusing a missing one, `.` or `..` before sending), query parameters (arrays repeated, null, undefined and empty strings left out), the JSON body, `Accept: application/json`, extra headers (merged by name whatever their case; they shall not replace the token or the JSON content type) and the bearer token (a string, or a function called before every request); it shall return the decoded JSON, the text of a non-JSON answer (empty included), or nothing for 204, and shall throw when a JSON operation answers with no body. | T (Node): `sdk/typescript/test/client.test.ts` (Oauthz), `test/types.test.ts`; T (live server): `ui/e2e/sdk.spec.ts` |
| REQ-SDK-003 | **If** the API answers 4xx or 5xx, **then** the SDK shall throw an `OauthzError` with the status, the problem (or a problem built from an answer that is not JSON, or whose standard members have the wrong types) and its code, the last segment of the problem's `type`. | T (Node): `sdk/typescript/test/client.test.ts` (problems); T (live server): `ui/e2e/sdk.spec.ts` |
| REQ-SDK-004 | **When** `paginate` is called on an operation that pages with `after` and `next`, the SDK shall yield every item, following `next` until it is null or empty, starting from a given `after`, with the arguments as they were when it started; **if** a page holds no list, **then** it shall throw. | T (Node): `sdk/typescript/test/client.test.ts` (pages); T (live server): `ui/e2e/sdk.spec.ts` |
| REQ-SDK-005 | The SDK shall accept only an https base URL, or plain http to a loopback address or `localhost` name, refusing others, and a base URL with a query or a fragment, when it is created, and shall not follow redirects: a 3xx (or a browser's opaque redirect) shall throw an `OauthzError` naming where it points, without reading its body. | T (Node): `sdk/typescript/test/client.test.ts` (base URL, redirects) |
| REQ-TF-001 | The Terraform provider shall manage `oauthz_org` (slug, name, parent), `oauthz_project` (organization, slug, name) and `oauthz_app` (every app field the API takes) with create, read, in-place update, delete and import by id; changing a field the API cannot update (slug, parent, owning organization or project, app type) shall replace the object. | T (Go): `TestScenarioAgainstFakeAPI`, `TestScenarioAgainstServer` (run by `scripts/e2e.sh`), `TestImportOrgAndProject`; CI: `terraform apply`, `plan -detailed-exitcode` and `destroy` of `terraform/examples/basic` |
| REQ-TF-002 | **When** the provider applies a plan, the new state shall hold every known planned value, nothing shall stay unknown, and a plan right after shall propose no change: an unset list, string or flag shall stay unset and an empty one empty whichever of null or empty the API answers, `grant_types` shall take the server's default when not set, `jwks` (a JSON object, numbers compared exactly) shall keep the configured text while it means the same JSON, and a confidential app's `client_secret` shall be kept from the create (null after an import). Leaving an argument out shall clear it on the server, except `grant_types`. | T (Go): `TestScenarioAgainstFakeAPI`, `TestScenarioAgainstServer`, `TestAppJWKS`, `TestEmptyGrantTypes`, `TestValueHelpers` |
| REQ-TF-003 | The provider shall take `url`, `token`, `token_file`, `ca_file`, `cert_file` and `key_file` from its configuration, else from the CLI's variables (`OAUTHZ_URL`, `OAUTHZ_TOKEN_FILE` over `OAUTHZ_TOKEN`, `OAUTHZ_CA_FILE`, `OAUTHZ_CERT_FILE`, `OAUTHZ_KEY_FILE`); **if** a setting is unknown until apply, **then** resources shall refuse changes until it is known; **if** the URL, token, token file, CA or client certificate is missing or unusable, or only one of certificate and key is set, **then** configuration shall fail naming it. | T (Go): `TestProviderConfiguration`, `TestMutualTLS`, `TestTLSSettingsRefused`, `TestResourcesNeedAConfiguredProvider` |
| REQ-TF-004 | The provider shall use TLS 1.3 (with `ca_file` trusted next to the system roots and the client certificate presented for mutual TLS), send the token only over https or over plain http to a loopback address or `localhost` name (which it shall dial at 127.0.0.1, without a proxy), refusing any other plain-http URL and a URL with a query or a fragment, and shall not follow redirects, failing with where the redirect points. | T (Go): `TestMutualTLS`, `TestTLSSettingsRefused`, `TestLocalhostIsPinnedAndRedirectsAreNotFollowed`, `TestClient` |
| REQ-TF-005 | **If** the API refuses a create, update, read or delete, **then** the provider shall report the problem's status, code and detail; a read that finds the object gone (the API's `not_found` problem) shall remove it from the state (so the next apply makes it again), and a delete of an object already gone shall succeed; any other 404, an empty answer or an answer for another object shall be an error that leaves the state as it was. | T (Go): `TestAPIFailuresAreReported`, `TestReadKeepsStateOnOddAnswers`, `TestScenarioAgainstFakeAPI`, `TestScenarioAgainstServer`, `TestClient` |
### 25.17 Mutual-TLS client authentication and certificate-bound tokens (MTLS, RFC 8705)

| ID | Requirement | Verification |
|---|---|---|
| REQ-MTLS-001 | **When** an app whose `token_endpoint_auth_method` is `tls_client_auth` authenticates at the token, PAR, device authorization, introspection or revocation endpoint, the system shall accept it only with a TLS client certificate that chains to `OAUTHZ_CLIENT_CERT_CA_FILE` (default `OAUTHZ_TLS_CA_FILE`) and carries the registered subject: the DN (RFC 4514, compared attribute by attribute), or a SAN DNS name (case-insensitive), URI, IP address or email address; with `client_id` in the request and no secret, Basic credentials or assertion. Otherwise it shall answer 401 `invalid_client`. | T: `mtls::tls_client_auth_needs_a_trusted_chain_and_the_registered_subject`, unit `oauthz_oidc::mtls::tests::*` |
| REQ-MTLS-002 | **When** `OAUTHZ_CLIENT_CERT_HEADER` and `OAUTHZ_CLIENT_CERT_PROXIES` are set, the system shall take the client certificate from that header (RFC 9440 with or without base64 padding, URL-encoded PEM, PEM or base64 DER), with its intermediates from a PEM chain or from `<header>-Chain` (RFC 9440 `Client-Cert-Chain`), only on a connection whose TCP peer, in IPv4 or IPv4-mapped IPv6 form, is in the proxies' addresses and that presented no certificate itself, shall ignore an unreadable one, and shall remove both headers from every request. Either setting without the other, or a value that is not a header name or IPs and CIDR ranges, shall stop the server at start-up. | T: `mtls::tls_client_auth_needs_a_trusted_chain_and_the_registered_subject`, unit `client_cert::tests::*`, `config::tls_tests::forwarded_client_certificates_need_trusted_proxies` |
| REQ-MTLS-003 | **When** an app whose method is `self_signed_tls_client_auth` authenticates, the system shall accept it only with a certificate that is the first `x5c` entry of a key in the app's `jwks`, whoever issued it. | T: `mtls::self_signed_tls_client_auth_uses_the_registered_certificate` |
| REQ-MTLS-004 | **Where** an app has `tls_client_certificate_bound_access_tokens`, the system shall refuse its token requests without a client certificate (400 `invalid_request`, before a code is spent) and bind the access tokens it issues to the certificate (`cnf.x5t#S256`, with `cnf.jkt` too under DPoP); a public client's refresh token shall be bound too and refused without its certificate or with another one (400 `invalid_grant`, without rotation), also after the app stops binding new tokens. Introspection shall report `cnf`. | T: `mtls::certificate_bound_tokens`, `http::mtls_optional_listener_passes_client_certificates_to_oauth` |
| REQ-MTLS-005 | **When** a certificate-bound access token is presented to UserInfo or the management API, the system shall accept it only from a request with the same client certificate, else 401. | T: `mtls::certificate_bound_tokens` |
| REQ-MTLS-006 | **If** a token exchange's subject or actor token is certificate-bound, **then** the system shall refuse it with `invalid_grant`. | T: `mtls::certificate_bound_tokens` |
| REQ-MTLS-007 | The system shall accept the RFC 8705 settings from the management API and dynamic client registration: the two methods for confidential clients only, `tls_client_auth` with exactly one valid `tls_client_auth_*` subject (a change of field replaces the subject), subjects with no other method, `self_signed_tls_client_auth` with `jwks` holding a certificate, keys with `x5c` holding a parseable X.509 certificate and no private parameters; others with 400 (`invalid_client_metadata` in registration). Changes shall be audited with `app.updated`. | T: `mtls::mtls_settings_are_checked`, `mtls::tls_client_auth_needs_a_trusted_chain_and_the_registered_subject` |
| REQ-MTLS-008 | The console shall let app editors choose the two methods, the subject field and value, and certificate-bound tokens; the Terraform provider shall manage the same arguments. | T (browser): `ui/e2e/console.spec.ts` (mutual-TLS); T (Go): `TestScenarioAgainstServer` |
| REQ-MTLS-009 | Discovery shall list `self_signed_tls_client_auth` and `tls_client_certificate_bound_access_tokens: true` only where client certificates can arrive (a trusted proxy's header, or the HTTPS listener unless `OAUTHZ_MTLS=disabled`), and `tls_client_auth` only with CAs to check them against; **if** no CAs are configured, **then** `tls_client_auth` clients shall not authenticate. | T: `mtls::discovery_offers_what_certificates_allow` |
| REQ-MTLS-010 | **Where** `OAUTHZ_MTLS=optional`, the HTTPS listener shall ask for a client certificate, complete the handshake with any certificate whose key the client proves to hold or with none, and pass it to the application; `optional` without `OAUTHZ_TLS_LISTEN` shall stop the server at start-up. | T: `http::mtls_optional_listener_passes_client_certificates_to_oauth`, unit `config::tls_tests::mtls_can_ask_for_certificates_without_requiring_them`; T: `oauthz-tls` `optional_client_certificates_need_only_proof_of_possession` |

### 25.18 Client-initiated backchannel authentication (CIBA, OpenID CIBA Core 1.0)

| ID | Requirement | Verification |
|---|---|---|
| REQ-CIBA-001 | `/oauth/bc-authorize` shall accept a request only from an authenticated confidential client with the `urn:openid:params:grant-type:ciba` grant (else `invalid_client` or `unauthorized_client`), with `openid` in the scope and without `oauthz:api` (`invalid_scope`), a `request` object (`invalid_request`) or `authorization_details`; with exactly one hint: `login_hint` (a user id, a username or a verified email) or `id_token_hint` (an ID token this provider issued to the client, its expiry ignored); `login_hint_token` shall be refused. A hint that names no active user shall answer `unknown_user_id`; a `binding_message` that is blank, longer than 100 characters, or holds a line break or another control character shall answer `invalid_binding_message`; `requested_expiry` shall be a positive number of seconds, capped at 1800 (default 600). The answer shall be `auth_req_id`, `expires_in` and `interval` 5, and the endpoint shall draw from the token rate-limit bucket. | T: `ciba::ciba_poll_mode`; R: `hardening::bucket` |
| REQ-CIBA-002 | **When** a request is accepted, the system shall tell the user by the app's `backchannel_user_notification`: `email` (to a verified address) or `sms` (to a verified number), with the app's name, the binding message and a link to `/ui/ciba`, never the `auth_req_id`; `actions` sends nothing. It shall record `user.backchannel_authentication_requested` (with the approval link and channel, for Actions targets) in every case. **If** the user has no verified address for the channel, **then** it shall answer `access_denied`; **if** sending fails, **then** `server_error` and nothing shall be kept. The message shall be sent before the request is stored, with no transaction open, and an HTTP provider that answers anything but 2xx (a redirect included) has not delivered it. | T: `ciba::ciba_poll_mode`; U: `sender::tests::a_redirecting_or_unreachable_http_provider_has_not_delivered` |
| REQ-CIBA-003 | Only the user the request names shall see and decide it, from the hosted UI session with the CSRF header; for anyone else the request shall not exist (404). Approval shall enforce the rules of an authorization request (an active account, the request's organization's membership and policy), shall be refused while impersonating, shall be possible once, and shall be recorded as `user.backchannel_authentication_decided` with the request's organization. | T: `ciba::ciba_poll_mode`, `ciba::ciba_organizations`; T (browser): `ui/e2e/console.spec.ts` |
| REQ-CIBA-004 | Polling the token endpoint with the CIBA grant shall answer `authorization_pending`, `slow_down` (widening the interval by 5 seconds), `access_denied`, `expired_token`, or, once, tokens from the approving session (an ID token with its `auth_time` and `amr`, a refresh token with `offline_access`, the request's organization context); a request of another client, a used one, or one whose session ended, whose user is no longer active or no longer a member of the request's organization shall answer `invalid_grant`. | T: `ciba::ciba_poll_mode`, `ciba::ciba_organizations`; T (browser): `ui/e2e/console.spec.ts` |
| REQ-CIBA-005 | **Where** an app uses ping mode, a request shall need a `client_notification_token` that is a bearer token (RFC 6750 `b64token`) of at most 1024 characters, and **when** the user approves or denies, the system shall POST `{"auth_req_id"}` with that token as a Bearer credential to the app's `backchannel_client_notification_endpoint` through the outbound address policy, waiting at most 5 seconds, only if that endpoint, read once the decision is stored, is still the one registered when the request was made (a request that recorded none shall not be pinged); a failed call (any answer but 2xx) shall be logged, with the endpoint's origin only, and leave the decision in place. A decision shall be refused once the request has expired, checked after any wait for its row. The token and `auth_req_id` shall be stored only sealed, and `oauthz rekey` shall re-seal them. | T: `ciba::ciba_ping_mode`, `ciba::ciba_ping_respects_the_outbound_policy`, `http::master_key_rotation_reseals_secrets` |
| REQ-CIBA-006 | The management API, dynamic client registration, the console and the Terraform provider shall manage `backchannel_token_delivery_mode` (`poll`, `ping`; null means poll), `backchannel_client_notification_endpoint` (https, required by ping and allowed only with it) and `backchannel_user_notification` (`email`, `sms`, `actions`); the grant shall be for confidential clients only, and registration shall refuse `backchannel_user_code_parameter: true`. | T: `ciba::ciba_app_settings`; T (browser): `ui/e2e/console.spec.ts`; T (Go): `TestScenarioAgainstServer` |
| REQ-CIBA-007 | Discovery shall publish `backchannel_authentication_endpoint`, `backchannel_token_delivery_modes_supported` (`poll`, `ping`), `backchannel_user_code_parameter_supported: false` and the CIBA grant type. | T: `ciba::ciba_poll_mode` |

---

# Part B — Combination requirements (flows that interact)

Each subsection names the flows it combines and states the requirements
that only make sense when they interact.

## 26.1 CMB-01 Org-scoped PAT × ReBAC × audit

Flows: PAT (§6), AUTHZ (§7), AUD (§8).

| Id | Requirement | Verification |
|---|---|---|
| REQ-CMB-01-1 | **While** a request is authenticated with an org-scoped PAT, the system shall grant a permission only if both conditions hold: the object lies in the token's org subtree, **and** the ReBAC check passes. Neither condition alone suffices. | R: `Auth::can` |
| REQ-CMB-01-2 | **When** an org-scoped token performs a mutation, the system shall record the token's id as the actor's credential in the audit event. | T: `http::management_audit_and_actions` |
| REQ-CMB-01-3 | **If** an org-scoped token tries to reach the tenant itself, the system object, or an object whose owner cannot be determined, **then** the system shall deny it (fail closed). | R: `Auth::within_org_scope` |

## 26.2 CMB-02 Tenant provisioning × audit × webhooks

Flows: SYS (§3), AUD (§8), ACT (§9).

| Id | Requirement | Verification |
|---|---|---|
| REQ-CMB-02-1 | **When** a super admin creates a tenant, the system shall commit three things atomically: the tenant row, the `tenant.created` events in both tenants, and the webhook deliveries for matching executions. | R: `store::tenants::create` + `AuditedTx::commit` |
| REQ-CMB-02-2 | **If** enqueueing the webhook deliveries fails, **then** the tenant shall not be created. A change is never committed without its audit trail and outbox. | R: `AuditedTx::commit` |
| REQ-CMB-02-3 | Webhooks configured inside the new tenant shall receive only that tenant's events. Webhooks of the super admin's tenant shall receive the copy recorded there. | R: per-tenant execution resolution |

## 26.3 CMB-03 Custom domain × host routing × issuer × tokens

Flows: DOM (§5), TEN (§2), KEY/JWT (§13–14), OAuth (§16–22).

| Id | Requirement | Verification |
|---|---|---|
| REQ-CMB-03-1 | **When** a custom domain is verified, requests to it shall resolve to its tenant (and org), and its discovery document shall use `https://<custom-host>` as issuer. | T: `http::host_routing_discovery_and_branding` |
| REQ-CMB-03-2 | Tokens shall carry the `iss` of the host that issued them. Verification shall require exactly that issuer, so a token from one host is not accepted as one from another host of the same tenant. | R: `signing::verify_access_token`, `oauth::issue` |
| REQ-CMB-03-3 | **While** a domain is pending, it shall act as an unknown host: canonical issuer, default tenant. An attacker who claims a domain without proving DNS control shall therefore neither mint tokens with that issuer nor receive its tenant's cookies. | T: `http::host_routing_discovery_and_branding` |
| REQ-CMB-03-4 | Session and flow cookies shall be host-only (no `Domain` attribute), so a session on one tenant's or org's host is never sent to another host. | R: `oauth::set_cookie` |

## 26.4 CMB-04 Authorization × login × membership policy (step-up)

Flows: OAUTH-AUTHZ (§16), LOGIN (§17), POL (§12), ORG (§4).

| Id | Requirement | Verification |
|---|---|---|
| REQ-CMB-04-1 | **When** an authorization request has an org context, the system shall issue a code only if the user is a member of the org (directly or through inherited admin/owner relations) **and** the org's effective policy has no unmet requirement. | T: `http::oauth_authorization_code_flow_end_to_end` (non-member denied) |
| REQ-CMB-04-2 | **If** the only unmet requirement is a non-SSO re-authentication (the session is too old for `max_auth_age_secs`), **then** the system shall start a new login flow instead of denying. | R: `oauth::authorize::finish` |
| REQ-CMB-04-3 | **If** an unmet requirement is not recoverable (email domain, IP allow-list), **then** the system shall redirect with `access_denied` and the unmet requirements in the description; recoverable requirements trigger the step-up (REQ-STEP-001). | R: `oauth::authorize::finish` |
| REQ-CMB-04-4 | Policy shall be re-evaluated on every authorization, including SSO, against the session's authentication events. A policy tightened after sign-in shall therefore apply at the next authorization. | R: `oauth::authorize::finish` |
| REQ-CMB-04-5 | **When** a login flow completes, the system shall have audited the session creation before any code is issued. A code never exists for an unaudited sign-in. | R: `oauth::login::password` |

## 26.5 CMB-05 Token issuance × function hooks × protected claims

Flows: OAUTH-CODE/RT/CC (§19–21), ACT function hooks (§9).

| Id | Requirement | Verification |
|---|---|---|
| REQ-CMB-05-1 | **Where** `function:pre_access_token` or `function:pre_id_token` executions exist, the system shall call them while issuing tokens. Each call carries the draft claims and a context (client, grant type, tenant, org, user). | T: `userinfo::userinfo_and_logout_edges`; R: `oauth::issue::run_hook` |
| REQ-CMB-05-2 | A hook may add, change or remove non-protected claims. **If** it tries to change or remove a protected claim (`iss`, `sub`, `aud`, `exp`, `iat`, `nbf`, `jti`, `client_id`, `scope`, `tenant_id`, `org_id`, `sid`, `auth_time`, `amr`, `acr`, `azp`, `nonce`, `at_hash`, `c_hash`, `cnf`), **then** the system shall keep the original value. | T: `userinfo::userinfo_and_logout_edges`; R: `oauth::issue::PROTECTED_CLAIMS` |
| REQ-CMB-05-3 | **If** a hook execution with `interrupt_on_error` fails, **then** the token request shall fail with `server_error`, and no tokens, refresh records or audit events shall be committed. | T: `userinfo::userinfo_and_logout_edges`; R: `oauth::issue` (inside the AuditedTx) |
| REQ-CMB-05-4 | **Where** `function:pre_userinfo` exists, the system shall apply the same claim protection to UserInfo responses. | T: `userinfo::userinfo_and_logout_edges`; R: `oauth::userinfo::userinfo` |
| REQ-CMB-05-5 | `at_hash` shall be computed over the final access token, after hooks run, so the ID token always binds the token actually returned. | R: `oauth::issue::issue` |

## 26.6 CMB-06 Refresh rotation × revocation × logout × audit

Flows: OAUTH-RT (§20), OAUTH-REV, OAUTH-LOGOUT (§22), AUD (§8).

| Id | Requirement | Verification |
|---|---|---|
| REQ-CMB-06-1 | **When** reuse is detected, the system shall revoke the family in the same transaction that records `token.refresh_reuse_detected`. After that, both the attacker's and the victim's latest refresh tokens shall fail. | K: `logic::grant::proofs::refresh_rotation`; T: `http::oauth_authorization_code_flow_end_to_end` |
| REQ-CMB-06-2 | **When** a session ends by logout, every refresh token bound to it shall stop rotating. Every access token carrying its `sid` shall become inactive at UserInfo and introspection, even before the token expires. | T: `http::oauth_authorization_code_flow_end_to_end` |
| REQ-CMB-06-3 | **When** a refresh token is revoked through `/oauth/revoke`, the system shall revoke its whole family, including successors already issued. | R: `oauth::token::revoke` |
| REQ-CMB-06-4 | Revocation (by reuse, logout or `/oauth/revoke`) shall be visible to all instances immediately, because it is stored in Postgres and checked on every use. | R: `store::oauth` |

## 26.7 CMB-07 Code replay × refresh family × access token revocation

Flows: OAUTH-CODE (§19), OAUTH-RT (§20), OAUTH-REV (§22).

| Id | Requirement | Verification |
|---|---|---|
| REQ-CMB-07-1 | **When** a code is redeemed, the system shall record the refresh family and access token jti it produced. A later replay of the code shall revoke both. | T: `http::oauth_authorization_code_flow_end_to_end` |
| REQ-CMB-07-2 | **When** a family revoked by code replay is later used, the system shall refuse it like any revoked family: `invalid_grant`, with no new reuse cascade. | K: `logic::grant::proofs::refresh_rotation` (revoked ⇒ never Rotate) |

## 26.8 CMB-08 Key rotation × token verification × JWKS

Flows: KEY (§13), JWT (§14), UserInfo/introspection (§22).

| Id | Requirement | Verification |
|---|---|---|
| REQ-CMB-08-1 | **When** keys are rotated, tokens signed by the retired key shall keep verifying (through JWKS, introspection and UserInfo) for the grace period, which exceeds every token lifetime that key issued. | R: `store::keys::published_jwks` |
| REQ-CMB-08-2 | New tokens shall be signed only with the active key. | R: `signing::signing_key` |
| REQ-CMB-08-3 | **If** a token's `kid` is not in the tenant's published set, **then** the system shall reject it. Keys of other tenants are never consulted. | T: `jwt::tests::roundtrip_and_failures`; R: tenant-scoped `published_jwks` |

## 26.9 CMB-09 Membership removal × tokens × authorization

Flows: ORG membership (§4), OAUTH-RT (§20), AUTHZ (§7).

| Id | Requirement | Verification |
|---|---|---|
| REQ-CMB-09-1 | **When** a member is removed from an org, the next refresh of any org-bound grant of that user shall fail (`invalid_grant`), and so shall the redemption of any outstanding org-bound code. | R: `oauth::token::still_member` |
| REQ-CMB-09-2 | Access tokens already issued shall stay valid until they expire (at most 15 minutes) unless revoked. Resource servers that need instant effect shall introspect or use the authz API. | R: design decision |

## 26.10 CMB-10 Tenant isolation across all flows

Flows: all.

| Id | Requirement | Verification |
|---|---|---|
| REQ-CMB-10-1 | Every lookup of a tenant-owned record (users, apps, orgs, sessions, flows, codes, refresh tokens, keys, tuples, audit) shall filter by the tenant resolved from the host. | R: all `store::*`; T: `http::management_audit_and_actions` |
| REQ-CMB-10-2 | Access tokens shall carry `tenant_id`. **If** a token is presented to another tenant, **then** the system shall reject it even if its signature verified. | R: `signing::verify_access_token` |
| REQ-CMB-10-3 | Super admins shall not gain any permission inside other tenants by being super admins. | T: `http::management_audit_and_actions` |

## 26.11 CMB-11 Audit × Actions outbox atomicity

Flows: AUD (§8), ACT (§9), every mutating flow.

| Id | Requirement | Verification |
|---|---|---|
| REQ-CMB-11-1 | For every mutating flow, the data change, its audit events and their webhook deliveries shall commit together or not at all. | T: `http::mutations_without_audit_events_are_refused`, `http::management_audit_and_actions` |
| REQ-CMB-11-2 | **When** token-endpoint events (`token.issued`, `token.revoked`, reuse and replay detection) occur, they shall be deliverable to webhooks like any other event. | R: `AuditedTx` used by `oauth::token` |

## 26.12 CMB-12 Org-restricted apps × org hosts × nested orgs

Flows: APP (§15), OAUTH-AUTHZ (§16), TEN (§2), ORG (§4).

| Id | Requirement | Verification |
|---|---|---|
| REQ-CMB-12-1 | **Where** an app lists `allowed_orgs`, the system shall authorize it only in the context of a listed org or a descendant of one. **If** there is no org context, **then** the system shall reject the request. | T: `authorize::authorization_requests`; R: `oauth::authorize::check_allowed_org` |
| REQ-CMB-12-2 | **When** the request arrives on an org host (subdomain or custom domain), the host's org shall be the context and shall override any `org_id` parameter. A link cannot switch the org a user signs into on that host. | R: `oauth::authorize::authorize` |

---

# Part C — Verification

## 27. Traceability matrices

### 27.1 Kani proof harnesses

| Harness | Proves | Bounds |
|---|---|---|
| `oauthz_zid::proofs::alphabet_bijection` | REQ-GEN-002, -003 (per character) | all bytes |
| `oauthz_zid::proofs::digits_roundtrip` | REQ-GEN-002 | all u128 |
| `oauthz_zid::proofs::digits_canonical` | REQ-GEN-003 | all 26-digit arrays |
| `oauthz_zid::proofs::region_validation` | REQ-GEN-004 | arbitrary byte strings ≤ 17 bytes |
| `logic::time_window::proofs::exp_semantics` | REQ-JWT-004 | all i64 triples |
| `logic::time_window::proofs::nbf_semantics` | REQ-JWT-005 | all i64 triples |
| `logic::backoff::proofs::bounded_and_monotone` | REQ-ACT-012 | all i32 |
| `logic::allow_list::proofs::tighten_is_intersection` | REQ-POL-002 | lists ≤ 3 of u8 |
| `logic::allow_list::proofs::min_bound_is_stricter` | REQ-POL-003 | all Option<i64> |
| `logic::allow_list::proofs::subset_sound` | REQ-OAUTH-RT-004 | lists ≤ 3 of u8 |
| `logic::otp::proofs::single_step_safety` | REQ-OTP-003, -004, -006 | all u32 states |
| `logic::otp::proofs::sequence_bounds` | REQ-OTP-005 | 6 submissions, max ≤ 4 |
| `logic::totp::proofs::accepted_step_is_fresh_and_in_window` | REQ-TOTP-002, -003 | all u64 now/last, skew ≤ 2, any match set |
| `logic::pkce::proofs::ct_eq_is_equality` | REQ-GEN-009, REQ-OAUTH-CODE-005 | inputs ≤ 4 bytes |
| `logic::pkce::proofs::verifier_syntax` | REQ-OAUTH-CODE-005 | verifiers ≤ 128 bytes |
| `logic::redirect::proofs::non_loopback_requires_exact_match` | REQ-OAUTH-AUTHZ-003 | `https://a` + ≤ 5 arbitrary bytes, each side |
| `logic::redirect::proofs::loopback_only_port_varies` | REQ-OAUTH-AUTHZ-003 | `http://127.0.0.1` + ≤ 5 arbitrary bytes, each side |
| `logic::secret::proofs::classification_is_exact` | REQ-GEN-010, REQ-PAT-002 | 46-byte strings, 2 prefixes |
| `logic::host::proofs::classification_reconstructs_host` | REQ-TEN-002, -003, -004 | arbitrary hosts ≤ 7 bytes, base `b.c` |
| `logic::host::proofs::well_formed_hosts_are_recognised` | REQ-TEN-001 (completeness of slug routing) | all one-byte labels |
| `logic::grant::proofs::code_redemption` | REQ-OAUTH-CODE-002, -003, -004 | all fact combinations |
| `logic::risk::proofs::score_bounded_and_monotone` | REQ-RISK-001 | all signal combinations, all i32 failure counts |
| `logic::risk::proofs::decide_gated` | REQ-RISK-002 | all u8 scores and thresholds, every action |
| `logic::grant::proofs::refresh_rotation` | REQ-OAUTH-RT-001, -002, -003, REQ-CMB-06-1, REQ-CMB-07-2 | all fact combinations |

The server delegates to these exact functions, so the proofs cover
production code paths:

- `oauthz_domain::policy` → `allow_list`
- `oauthz_authn::{otp, totp}` → `otp`, `totp`
- `oauthz_store::actions::backoff_secs` → `backoff`
- `oauthz_domain::token::parse_secret_kind` → `secret`
- `server::tenancy::classify_host` → `host`
- `oauthz_oidc::{jwt, pkce, redirect}` → `time_window`, `pkce`, `redirect`
- `server::oauth::token` → `grant`
- `server::login::risk` → `risk`

Small bounds (string lengths, list sizes) follow the small-scope
hypothesis. Each bound is chosen to cover every branch of the function
under proof.

### 27.2 Integration tests

| Test | Requirements |
|---|---|
| `http::host_routing_discovery_and_branding` | TEN-001, -005, -007, DOM-003, OIDC-DISC-001, CMB-03-1, CMB-03-3 |
| `http::management_audit_and_actions` | SYS-003, ORG-001, -002, -004, DOM-001, -002, AUTHZ-006, AUD-003, -007, ACT-001, -002, -010, -020, CMB-01-2, CMB-10-1, CMB-10-3, CMB-11-1 |
| `http::mutations_without_audit_events_are_refused` | AUD-002, AUD-005, CMB-11-1 |
| `http::oauth_authorization_code_flow_end_to_end` | APP-001, -002, -003, USR-003, -005, ORG-005, OAUTH-AUTHZ-002, -004, -007, -008, -009, -011, LOGIN-001, -002, -005, -006, -007, -008, OAUTH-CLIENT-001, -003, -004, -005, OAUTH-CODE-003, -004, -006, -007, -008, OAUTH-RT-002, -004, OAUTH-CC-001, -002, OAUTH-UI-001, -002, OAUTH-INT-001, OAUTH-REV-001, -002, OAUTH-LOGOUT-001, -002, KEY-002, -006, AUD-006, CMB-04-1, CMB-06-1, CMB-06-2, CMB-07-1 |
| `http::mfa_otp_recovery_lockout_and_session_api` | STEP-001, STEP-002, UI-004 (server side), LOGIN lockout, recovery codes, session API |
| `http::consent_and_self_registration` | consent, self-registration, CAPTCHA gate |
| `http::hardening_headers_cors_rate_limit_and_metrics` | OPS-001, OPS-002, OPS-003, CORS per tenant |
| `http::management_crud_teams_and_scim` | SCIM-001…003, FED-004, teams, management CRUD |
| `http::org_restrictions_key_rotation_and_membership_revocation` | ORG-008, KEY-005, CMB-08-1, CMB-09-1, CMB-12, STEP-001 |
| `http::hosted_ui_is_served_with_spa_fallback` | UI-001, OPS-005 |
| `http::custom_roles_and_impersonation` | ROLE-001, -002, IMP-002…006 |
| `http::org_admins_cannot_take_over_accounts_outside_their_org` | PRIV-001…005, FED-001, -003 |
| `http::pat_scopes_and_code_send_throttling` | PRIV-006, -007 |
| `http::session_idle_timeout_and_token_lifetimes` | PRIV-012 |
| `http::audit_chain_detects_tampering_and_exports` | PRIV-013 |
| `http::org_policy_applies_to_management_api` | PRIV-014, -015 |
| `http::shared_passkey_rp_id_publishes_related_origins` | PRIV-020 |
| `http::password_policy_reset_and_invitations` | ACCT-001, -002, -003 |
| `http::master_key_rotation_reseals_secrets` | ACCT-004, CIBA-005 |
| `http::list_endpoints_paginate_with_cursors` | ACCT-006 |
| `http::attacks_are_refused` | ACCT-007, OAUTH-CODE (client binding), LOGIN (flow binding) |
| `http::federation_jit_membership` | FED-002 |
| `http::rate_limits_are_shared_through_redis` | REDIS-001 |
| `authorize::pushed_request_refusals` | PAR-001, JAR-001 |
| `jar::signed_request_objects` | JAR-001, JAR-002 |
| `ciba::ciba_poll_mode` | CIBA-001, CIBA-002, CIBA-003, CIBA-004, CIBA-007 |
| `ciba::ciba_organizations` | CIBA-003, CIBA-004 |
| `ciba::ciba_redemption_starts_over_when_the_request_changes`, `token::redemptions_start_over_when_their_row_changes` | OAUTH-CODE-001 |
| `ciba::ciba_ping_mode`, `ciba::ciba_ping_respects_the_outbound_policy` | CIBA-005 |
| `ciba::ciba_app_settings` | CIBA-006 |
| `device::device_grant_edges` | DEV-001, DEV-002 |
| `http::advanced_oauth_protocols` | PKJ-001, -002, -003, DPOP-001…005, PAR-001, -002, DEV-001, -002, TX-001, -002, RES-001, FCL-001, -002, OAUTH-CLIENT-001, -002, OIDC-DISC-001 |
| `http::dpop_server_nonces` | DPOP-006 |
| `http::pg_list_objects`, `engine::list_objects_matches_brute_force` | AUTHZ-007 |
| `http::housekeeping_purges_and_applies_retention` | OPS-007 |
| `housekeeping::housekeeping_runs_on_a_timer_and_survives_failures` | OPS-007 |
| `signing::signing_keys_under_races_corruption_and_stale_caches` | KEY-002, KEY-007 |
| `shutdown::sigterm_drains_in_flight_requests_and_exits` | OPS-004 |
| `routes::tests::openapi_documents_every_route_and_nothing_else` | OPS-008 |
| `telemetry::traces_are_exported_and_propagated` | OPS-009 |
| `http::saml_sign_in`, `saml::tests` (authn) | SAML-001 … SAML-006 |
| `http::saml_encryption_and_single_logout`, `saml::tests`, `saml::sp::tests` (authn) | SAML-003, SAML-007 … SAML-011 |
| `scim::scim_discovery_and_tenant_wide_users`, `scim::scim_groups_and_org_bound_tokens` | SCIM-001 … SCIM-004 |
| `setup_links::org_admins_create_list_and_revoke_setup_links` | SETUP-001 |
| `setup_links::a_setup_link_configures_the_orgs_identity_provider` | SETUP-002, SETUP-003 |
| `setup_links::a_setup_link_creates_the_orgs_scim_tokens` | SETUP-004 |
| `setup_links::only_live_setup_links_are_accepted` | SETUP-002 |
| `federation::*` (mock OpenID provider) | FED-001, FED-003, FED-007, FED-008, FED-009, FED-010 |
| `login_page::fallback_page`, `login_page::hosted_ui_takes_over` | LOGIN-008 |
| `me::*` (software passkey authenticator) | ACCT-008, contact verification, sessions, consents |
| `factors::*` (software passkey authenticator) | LOGIN-005, STEP-001, PK-001 |
| `acme::*` (in-process ACME CA) | OPS-010, OPS-011 |
| `custom_login::*` | UI-006, UI-007, UI-008 |
| `risk::*` | RISK-001…005 |
| `analytics::sign_in_figures_come_from_the_audit_log` | ANA-001, ANA-002 |
| `flows::*` (re-verifying a session) | ANA-004 |
| `flows::*` | CAP-003, LOGIN-003, LOGIN-009, PRIV-010, PRIV-019, STEP-001 |
| `audit_stream::workers_ship_and_retry` | AUD-009 (workers, TLS and stdout sinks, retries) |
| `cli::*` (the real binary) | OPS-016, OPS-011 (`serve` with built-in TLS), OPS-020 |
| `management_cli::*` | OPS-021, OPS-022 |
| `actions::deliveries_targets_and_calls` | ACT-001, ACT-004, ACT-012, ACT-021 |
| `actions::worker_delivers_on_notify` | ACT-010 |
| `apps::registration_and_update_rules` | APP-002, APP-004, APP-006, PKJ-002, PKJ-003 |
| `authorize::authorization_requests` | OAUTH-AUTHZ-001, OAUTH-AUTHZ-005, OAUTH-AUTHZ-006, OAUTH-AUTHZ-007, OAUTH-AUTHZ-009, OAUTH-AUTHZ-010, OAUTH-AUTHZ-013, CMB-12-1 |
| `http::api_tour` | OPS-008 |
| `http::apple_sign_in` | FED-005 |
| `http::audit_events_stream_to_jsonl_sinks` | AUD-009 |
| `http::builtin_tls_acme_issuance_with_pebble` | OPS-010 |
| `http::builtin_tls_serving_and_refusals` | OPS-010, OPS-011 |
| `http::ldap_sign_in` | FED-006 |
| `http::mtls_requires_a_client_certificate_from_the_ca` | OPS-014, OPS-015 |
| `http::remapped_routes_are_served_and_advertised` | OPS-012 |
| `impersonation::tickets_restore_and_expiry` | IMP-004, IMP-005, IMP-006, IMP-008, DCR-001, SETUP-001 |
| `impersonation::who_may_impersonate_whom` | IMP-002, IMP-003, IMP-009 |
| `logout::a_password_change_logs_out_the_other_sessions` | BCL-001 |
| `logout::apps_get_a_logout_token` | BCL-001 |
| `logout::refused_endpoints_get_nothing` | BCL-001 |
| `teams_domains::team_members_come_and_go` | ORG-010, ACCT-006 |
| `teams_domains::domains_verified_and_deleted` | DOM-002, DOM-005, DOM-006 |
| `authz_api::tuple_writes_and_checks` | AUTHZ-003, AUTHZ-008 |
| `members::members_and_their_roles` | ORG-006, ORG-007, ORG-008, ORG-009 |
| `passwords::breach_check_fails_open` | ACCT-003 |
| `principals::service_accounts_and_tokens` | PAT-003, PAT-005, PAT-006 |
| `principals::tenants_and_projects_go_away` | SYS-006 |
| `registration::initial_access_tokens_are_managed_per_project` | DCR-001 |
| `registration::initial_access_tokens_expire_run_out_and_stay_in_their_tenant` | DCR-004, DCR-005, DCR-007 |
| `registration::registered_clients_are_managed_with_their_registration_access_token` | DCR-006, DCR-007 |
| `registration::registration_creates_apps_under_the_console_rules` | DCR-002, DCR-003, DCR-004 |
| `rar::authorization_code_and_refresh` | RAR-003, RAR-004 |
| `rar::client_credentials` | RAR-005 |
| `rar::consent_every_time` | RAR-003 |
| `rar::declarations` | RAR-001, RAR-002 |
| `rar::dynamic_registration` | RAR-001 |
| `rar::pushed_and_signed_requests` | RAR-002 |
| `rar::refusals` | RAR-001, RAR-002, RAR-005 |
| `roles::impersonators_cannot_hand_out_impersonation` | ROLE-002 |
| `roles::role_lifecycle_and_assignees` | ROLE-001, ROLE-002 |
| `tenant::providers_keep_secrets_send_and_go` | TEN-008 |
| `tenant::providers_that_cannot_send` | TEN-009 |
| `tenant::public_deployments_refuse_the_log_provider` | PRIV-018 |
| `token::client_authentication_and_grants` | OAUTH-CLIENT-003, OAUTH-CLIENT-006, OAUTH-INT-001, OAUTH-REV-002 |
| `token::codes_and_refresh_tokens_outlive_nothing` | OAUTH-CLIENT-007, OAUTH-CODE-006, OAUTH-RT-005, OAUTH-INT-002, OAUTH-REV-002 |
| `token::storage_failures_are_server_errors` | OAUTH-CLIENT-007 |
| `token::token_exchange_refusals` | OAUTH-CLIENT-007, TX-001, TX-002 |
| `userinfo::userinfo_and_logout_edges` | OAUTH-UI-001, OAUTH-UI-002, OAUTH-LOGOUT-002, CMB-05-1, CMB-05-2, CMB-05-3, CMB-05-4 |
| `users::administering_users` | USR-003, USR-007 |
| `users::impersonators_find_users` | USR-003 |
| `ui/e2e/console.spec.ts` (Playwright, `scripts/e2e.sh`) | UI-003 (password, refusal, reset), ACCT-001, ACCT-002, OPS-001, DEV-001, DEV-002 (hosted device page), FCL-002, DCR-008, RAR-003, CIBA-003, CIBA-004 (hosted approval page), CIBA-006 (console) |
| `ui/e2e/stages.spec.ts` | UI-003 (TOTP enrollment and step-up, recovery code, email code, passkey with a virtual authenticator, consent) |
| `ui/e2e/admin.spec.ts` | UI-002, UI-005, IMP-007, UI-003 (external OIDC IdP) |
| `sdk/typescript/test/client.test.ts`, `test/types.test.ts` (Node test runner, `make sdk`) | SDK-001, SDK-002, SDK-003, SDK-004, SDK-005 |
| `ui/e2e/sdk.spec.ts` | SDK-002, SDK-003, SDK-004 |
| `terraform/internal/provider` (Go tests, `make terraform`; `TestScenarioAgainstServer` in `scripts/e2e.sh`) | TF-001, TF-002, TF-003, TF-004, TF-005 |

## 28. Known gaps

None. Two behaviours that may look like gaps are deliberate:

- Front-channel logout needs the user's browser, so it runs when the browser signs out
  (RP-initiated logout, hosted UI sign-out, SAML Single Logout). Sessions an administrator,
  SCIM, a password change or the API ends notify apps by back-channel logout (REQ-BCL-001).
  Sessions that idle out or expire, impersonation sessions among them, notify no one: apps find out when their refresh token stops working.
- IdP-initiated SAML sign-in is refused (REQ-SAML-006): an unsolicited assertion cannot be
  bound to a sign-in the browser started, which is what stops login CSRF. IdP portals link
  to the application, which starts an SP-initiated sign-in.
