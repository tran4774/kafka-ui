# External authorization with OpenID AuthZEN

Kafbat UI can delegate every authorization decision to an external **Policy Decision Point (PDP)** that implements
the [OpenID AuthZEN Authorization API 1.0](https://openid.net/specs/authorization-api-1_0-final.html). Kafbat UI acts
as the **Policy Enforcement Point (PEP)**: before an API call is served (or a list is returned), it asks the PDP
whether the current user may perform the requested actions on the requested resources.

Any AuthZEN 1.0 compliant PDP works. Tested: **Keycloak 26.8** (`--features=authzen`). Expected to work: OpenFGA
(`--experimentals=authzen`), Topaz, Cerbos, OPA-based or in-house PDPs.

> The backend enforces every decision and filters every list (clusters, topics, consumer groups, schemas, connects,
> connectors). The web UI asks the same PDP which buttons to enable, see [Web UI](#web-ui).

## Enabling

```yaml
auth:
  type: OAUTH2            # any authenticated mode: OAUTH2, LDAP, LOGIN_FORM (DISABLED is rejected at startup)

rbac:
  authzen:
    enabled: true                   # Spring boolean (yes/on/1 work too); a non-boolean value fails startup
    url: https://keycloak.example.com/realms/kafbat/authzen   # PDP base URL; endpoint = url + path
    evaluation-path: /access/v1/evaluation                     # default
    evaluations-path: /access/v1/evaluations                   # default (batch endpoint)
    resource-id-template: "{type}:{cluster}"                   # default "{cluster}/{name}", see below
    timeout: 5s                     # each PDP call incl. token fetch, and all PDP calls of one request together
    batch:
      enabled: true                 # false = only single evaluations
      size: 50                      # checks per batch request (OpenFGA's default limit is 50)
      concurrency: 4                # parallel PDP requests per list
    subject:
      type: user                    # AuthZEN subject.type
      claims: [ email ]             # forwarded as subject.properties; "authorities" = granted authorities,
                                    # "provider" = login provider
      # provider-prefix: true       # required with several login providers, see "Several login providers"
    cache:
      enabled: true
      ttl: 30s                      # policy changes take effect after at most this long
      max-size: 10000
    oauth2:                         # PEP -> PDP authentication: OAuth 2.0 client credentials
      token-url: https://keycloak.example.com/realms/kafbat/protocol/openid-connect/token
      client-id: kafbat-pep
      client-secret: ${AUTHZEN_CLIENT_SECRET}
      scopes: [ ]
    headers: { }                    # static headers, e.g. X-Api-Key (never logged)
    truststore:                     # optional TLS settings for the PDP connection
      truststore-location: /etc/kafkaui/pdp-truststore.jks
      truststore-password: changeit
    keystore:                       # optional client certificate (mTLS)
      keystore-location: /etc/kafkaui/pep.p12
      keystore-password: changeit
```

Environment variables follow Spring's relaxed binding, e.g. `RBAC_AUTHZEN_ENABLED=true`,
`RBAC_AUTHZEN_URL=...`, `RBAC_AUTHZEN_RESOURCEIDTEMPLATE={type}:{cluster}`, `RBAC_AUTHZEN_OAUTH2_CLIENTSECRET=...`.

Startup fails on: an `enabled` value that is not a boolean, missing/non-absolute `url`, a path without leading `/`, an
invalid `resource-id-template`, a partially configured `oauth2` block, non-positive batch/timeout/cache settings,
`auth.type: DISABLED`, `rbac.authzen` settings in the dynamic config file, or several login providers without
`subject.provider-prefix`.
Plain `http://` URLs and `truststore.verify: false` are accepted for development but logged as warnings — in
production use TLS, otherwise decisions can be tampered with in transit.

When AuthZEN is enabled, `rbac.roles` and `rbac.default-role` are **ignored** (a warning is logged): the PDP is the
only source of truth. AuthZEN settings are not part of the dynamic (UI-editable) configuration; configure them in
`application.yml` or environment variables. Saving the configuration from the UI rewrites the dynamic config file
without them (AuthZEN would be off after the next restart), so startup fails when that file contains `rbac.authzen`.

## What Kafbat UI sends

Every protected operation is turned into one or more **checks**. The operation is allowed only if **all** checks are
permitted (`"decision": true`).

| Field | Value |
|---|---|
| `subject.type` | `rbac.authzen.subject.type` (default `user`) |
| `subject.id` | the authenticated user name: OIDC `user-name-attribute`, JWT `principal-claim-name` (default `sub`), opaque token `sub`, LDAP/form login name; `<provider>:<name>` with `subject.provider-prefix: true` |
| `subject.properties` | only the claims listed in `subject.claims`; `authorities` = granted authorities (e.g. AD groups, JWT roles via `authorities-claim-name`), `provider` = login provider |
| `resource.type` | `cluster`, `topic`, `consumer`, `schema`, `connect`, `connector`, `ksql`, `acl`, `audit`, `client_quotas`, `clusterconfig`, `applicationconfig` |
| `resource.id` | rendered from `resource-id-template` |
| `resource.properties` | `cluster`, `name` (topic name, group id, subject, connect name, or `connect/connector`); connectors also get `connect` and `connector` |
| `action.name` | lower-case action, see the table below |

Rules:

* Every operation on a cluster also checks `cluster` / `view` (a user must be able to see the cluster). Endpoints
  without a specific resource (brokers, metrics, consumer lag, …) only check `cluster` / `view`.
* An operation that needs several actions sends one check per action. Implications such as "`edit` implies `view`"
  are **not** applied by Kafbat UI — model them in your policies (table below).
* There is no connector → connect fallback: the PDP decides on `connector` checks; use `resource.properties.connect`
  if connector permissions should be inherited from the connect cluster. The connect list checks `connect` / `view`.

Single evaluation (`POST {url}/access/v1/evaluation`):

```json
{"subject": {"type": "user", "id": "alice", "properties": {"email": "alice@example.com"}},
 "resource": {"type": "topic", "id": "local/orders", "properties": {"cluster": "local", "name": "orders"}},
 "action": {"name": "messages_read"}}
```

Batch (`POST {url}/access/v1/evaluations`, used for lists and multi-check operations):

```json
{"subject": {"type": "user", "id": "alice"},
 "evaluations": [
   {"resource": {"type": "cluster", "id": "local", "properties": {"cluster": "local"}}, "action": {"name": "view"}},
   {"resource": {"type": "topic", "id": "local/orders", "properties": {"cluster": "local", "name": "orders"}}, "action": {"name": "view"}}],
 "options": {"evaluations_semantic": "execute_all"}}
```

Each request carries a fresh `X-Request-ID`, which is logged on failures to correlate with PDP logs.

### Several login providers

The login provider of a user is the OAuth2 client registration id (`auth.oauth2.client.<id>`), `bearer` for tokens
accepted by the resource server (`auth.oauth2.resource-server`), and the auth type (`ldap`, `login_form`) otherwise.
With more than one provider (e.g. two client registrations, or one plus the resource server) the same user name can
belong to different people, so startup fails until `rbac.authzen.subject.provider-prefix` says how to tell them apart:

* `true`: `subject.id` is `<provider>:<name>` (`github:alice`, `keycloak:alice`, `bearer:alice`).
* `false`: `subject.id` stays the plain name, for providers that share one user directory (e.g. a Keycloak login and
  bearer tokens issued by the same realm).

Keycloak looks the subject up by its own user name or id, so with Keycloak as the PDP keep one login provider and
broker other identity providers through Keycloak.

### Actions per resource type

| `resource.type` | `action.name` (→ actions the YAML RBAC model implies) |
|---|---|
| `cluster` | `view` |
| `applicationconfig`, `clusterconfig`, `acl`, `client_quotas` | `view`, `edit` (→ `view`) |
| `topic` | `view`; `create`, `edit`, `delete`, `messages_read`, `messages_produce`, `messages_delete`, `analysis_view` (→ `view`); `analysis_run` (→ `view`, `analysis_view`) |
| `consumer` | `view`; `delete`, `reset_offsets` (→ `view`) |
| `schema` | `view`; `create`, `edit`, `delete` (→ `view`); `modify_global_compatibility` |
| `connect`, `connector` | `view`; `create`, `edit`, `operate`, `delete`, `reset_offsets` (→ `view`) |
| `ksql` | `execute` |
| `audit` | `view` |

### Resource ids: `resource-id-template`

Placeholders `{type}`, `{cluster}`, `{name}`. Values are inserted verbatim. A placeholder without a value (no cluster
for `applicationconfig`, no name for cluster-wide resources) is dropped together with the one separator character
right before it (or right after it, at the start). An empty result becomes the resource type.

| Resource | `{cluster}/{name}` (default; OpenFGA, ABAC PDPs) | `{type}:{cluster}` (Keycloak, coarse) | `{type}:{cluster}/{name}` (Keycloak, per resource) |
|---|---|---|---|
| topic `orders` in `local` | `local/orders` | `topic:local` | `topic:local/orders` |
| connector `c1` of connect `con` | `local/con/c1` | `connector:local` | `connector:local/con/c1` |
| cluster `local` | `local` | `cluster:local` | `cluster:local` |
| cluster config of `local` | `local` | `clusterconfig:local` | `clusterconfig:local` |
| application config | `applicationconfig` | `applicationconfig` | `applicationconfig` |

## Decisions, errors and caching

* Only the JSON boolean `true` permits. A missing or non-boolean `decision` is a deny.
* The PEP fails closed. If the PDP cannot answer (timeout, connection error, non-2xx status, malformed response,
  token failure), the request is rejected with `403 Forbidden` and the message `Authorization service unavailable`;
  list endpoints fail the same way instead of returning partial results. A request waits at most `timeout` for its
  decisions, however many PDP calls they take.
* Requests without an authenticated user are denied.
* Decisions are cached per (subject incl. forwarded claims, resource, action) for `cache.ttl`. Errors are never
  cached. Forward only stable claims in `subject.claims` (not `exp`, `iat`, `jti`, …), otherwise caching is useless.
* Lists are checked as a whole: N items cost about ⌈(N+1)/`batch.size`⌉ PDP requests on a cache miss, at most
  `batch.concurrency` in parallel.

## Web UI

In AuthZEN mode `GET /api/authorization` returns `rbacEnabled: true` and `permissionMode: EVALUATE` (YAML RBAC returns
`LIST` together with the role permissions, as before). The UI then asks for the permissions behind the buttons it
renders: the checks of one render are batched (a few milliseconds) into one request to

```
POST /api/authorization/evaluations
{"checks": [{"clusterName": "local", "resource": "TOPIC", "action": "DELETE", "value": "orders"},
            {"clusterName": "local", "resource": "TOPIC", "action": "CREATE"}]}
→ {"decisions": [false, true]}
```

which turns every check into the same AuthZEN checks the corresponding API call is authorized with (cluster `view`
included), so the UI and the backend cannot disagree. Notes for policy authors:

* **Create buttons ask without a name** (`resource.properties.name` absent): the topic or connector does not exist yet.
  A policy that only grants by name pattern (e.g. a Keycloak regex policy on `name`) therefore never enables
  "Add a Topic"; grant `create` at the resource-type level.
* Connector actions are asked on the `connector` only (no fallback to the connect cluster's permissions), exactly as
  the backend enforces them.
* Buttons stay disabled while the decision is loading and when the PDP is unavailable: one error toast per outage,
  the UI pauses asking for a few seconds, then asks again every 15 seconds until it gets an answer, so an open page
  recovers by itself. A decision is reused in the browser for 30 seconds and asked again the next time a button needs
  it after that.
* The endpoint requires authentication, accepts at most 200 checks per request and answers `false` for checks that do
  not describe an operation (unknown cluster, action not applicable to the resource, `ALL`, a value longer than 512
  characters, …).

## Keycloak

Keycloak 26.7+ ships AuthZEN as an **experimental** feature: start it with `--features=authzen`. The PDP URL is
`https://<keycloak>/realms/<realm>/authzen`.

1. Create a confidential client (e.g. `kafbat-pep`) with **Client authentication**, **Service accounts** and
   **Authorization** enabled. Kafbat UI authenticates with its client credentials (`rbac.authzen.oauth2.*`), and
   Keycloak evaluates the authorization settings of *this* client. In its authorization settings set the
   **decision strategy** to **Affirmative** (any matching permission grants).
2. Create **scopes** named after the actions you use (`view`, `edit`, `create`, `delete`, `messages_read`, …).
3. Keycloak only evaluates resources registered by **name**, and the type must match. Topics and other Kafka
   resources are dynamic, so use the coarse template `{type}:{cluster}` and register one resource per type and
   cluster: `cluster:local` (type `cluster`), `topic:local` (type `topic`), `consumer:local` (type `consumer`), …,
   plus `applicationconfig` (type `applicationconfig`).
4. Narrow permissions by resource name with a **Regex policy** on the claim `name` with **Target context attributes**
   enabled (AuthZEN `resource.properties` become context attributes), e.g. pattern `public-.*`, and combine it with
   group/role policies through an **Aggregated policy** (decision strategy Unanimous).
5. Create **scope-based** or **resource-based permissions** that attach the policies to resources/scopes.

`subject.id` may be the Keycloak username or user id (UUID): use `preferred_username` as the user name attribute or
the default JWT `sub`. A ready-to-run example (realm export with users `alice`, `bob`, `carol`) is in
[`compose/ui-authzen-keycloak.yaml`](compose/ui-authzen-keycloak.yaml) and
[`compose/keycloak/kafbat-realm.json`](compose/keycloak/kafbat-realm.json).

## OpenFGA

Start OpenFGA with `--experimentals=authzen`; the PDP URL is `https://<openfga>/stores/<store-id>`. Keep
`batch.size` ≤ 50 (OpenFGA's default batch-check limit). With the default template `{cluster}/{name}` objects look
like `topic:local/orders`, `cluster:local`; `action.name` must match a relation of the object type, e.g.:

```
type cluster
  relations
    define viewer: [user, group#member]
    define view: viewer
type topic
  relations
    define cluster: [cluster]
    define view: [user, group#member] or view from cluster
    define messages_read: [user, group#member]
```

## Limitations

* Endpoints outside the RBAC model are not checked by the PDP either: `/metrics/**` (public) and the smart-filter
  test endpoint.
* LDAP (non-Active Directory) logins carry no groups; Active Directory groups are available via the `authorities`
  pseudo-claim. The login name is used as typed.
* No AuthZEN search APIs and no `/.well-known/authzen-configuration` discovery yet; one PDP for all clusters.
