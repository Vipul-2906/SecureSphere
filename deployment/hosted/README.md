# Hosted repository assessment

This profile serves a signed-in public demo and an invite-only GitHub repository assessment workspace over HTTPS. The home page opens `/demo/`, where visitors can explore a fixed fictional report after OIDC sign-in. The sample is served independently of workspace data and is available while the worker is stopped.

The private workspace lives at `/scan/`. Organization membership scopes its history, report details, and JSON and SBOM exports. The `member` role submits scans and the `viewer` role reads results. A separate worker host leases jobs and scans public repository snapshots without executing repository code.

The hosted image starts `app.hosted:app`. It offers the assessment workflow. The existing trusted release CLI, local evidence console, Kubernetes admission, and Falco operate through the separate local integration. Production customer CI identity, customer-cluster admission, and private repository onboarding need their own deployment and acceptance work.

## Infrastructure and credentials

- Provision a Linux API host with Docker Compose. Point the public hostname at it and allow 80 and 443 for Caddy's certificate provisioning and HTTPS. Keep Docker and the upstream container ports private. Reserve a separate Linux VM for each worker and allow the worker's stable outbound IP or trusted private subnet at the edge.
- Provision a dedicated PostgreSQL database on a private network, with backups, server certificate validation and two logins. The migration owner creates the tables and runs migrations. Create `securesphere_hosted_runtime` as a separate login and apply the grants below. Each URL file uses the `postgresql+psycopg` scheme, with `sslmode=verify-full` and a trusted CA for managed PostgreSQL. Supply any required CA to the database client image at build time.
- Register a confidential OpenID Connect client with the redirect URL `https://<host>/oauth2/callback`. Enable authorization code flow with PKCE S256 and use an ID token with the configured issuer, this client as its audience, and a stable `sub`. Use a dedicated issuer or client for this service. Treat changes to the issuer and its subject mapping as an identity migration.
- Generate two distinct URL-safe service credentials, each with 32 random bytes encoded using `secrets.token_urlsafe(32)`. Keep the ingress credential on the API host. Copy only the worker credential to the worker host. The OIDC cookie secret file contains 32 raw random bytes. Protect the directory containing secret files and set file ownership and permissions so the intended container users can read their mounts. The runtime, migration, IdP and worker services each receive only the secret files shown in their Compose definitions.
- Set the worker VM firewall to deny connections from scanner containers to internal networks, cloud metadata, and the Docker API, and restrict outbound access to DNS and the HTTPS destinations required for GitHub and advisory lookup. Verify this at the workload network level. Place no cloud instance credentials, private keys, or unrelated containers on worker VMs. The worker controller has access to its local Docker socket. Scanner containers receive bounded temporary storage and lack the controller socket and worker credential.
- Use verified registry digests for the application, scanner, controller, Caddy and OAuth2 Proxy. Use OAuth2 Proxy with support for `trusted_proxy_ips` and `cookie_secret_file`, as documented in the [OAuth2 Proxy configuration reference](https://oauth2-proxy.github.io/oauth2-proxy/configuration/overview/). Use a Caddy version supporting [request body limits](https://caddyserver.com/docs/caddyfile/directives/request_body).

## Publish the images

From the checkout root, set `SS_REGISTRY` to a registry namespace you control and `SS_RELEASE` to a unique version. Authenticate to the registry before pushing. Start with the scanner image.

```bash
docker build -t "$SS_REGISTRY/scanner:$SS_RELEASE" .
docker push "$SS_REGISTRY/scanner:$SS_RELEASE"
```

Set `SS_SCANNER_IMAGE` to the registry reference with the manifest digest from the push. Use it as the immutable base for the hosted API and worker builds.

```bash
docker build -f deployment/hosted/Dockerfile \
  --build-arg API_IMAGE="$SS_SCANNER_IMAGE" \
  -t "$SS_REGISTRY/hosted:$SS_RELEASE" .
docker build -f build/controller.Dockerfile \
  --build-arg API_IMAGE="$SS_SCANNER_IMAGE" \
  -t "$SS_REGISTRY/worker:$SS_RELEASE" .
docker push "$SS_REGISTRY/hosted:$SS_RELEASE"
docker push "$SS_REGISTRY/worker:$SS_RELEASE"
```

Record the three registry manifest digests printed by the pushes. Use `registry/name@sha256:…` in the Compose environment files. Build for the Linux architecture used by the server and worker. The scanner and host images use the repository's existing checksum-pinned scanner binaries and package requirements.

## Start the API and sign-in gateway

From `deployment/hosted`, copy `server.env.example` to a private `.env.server` and fill in DNS, identity, registry digests and file paths. Set the worker CIDR to an actual source IP seen by Caddy. The example assumes Caddy terminates HTTPS directly. If an external load balancer sits in front of it, enforce the worker source restriction at that boundary too and verify the trusted-proxy configuration before opening traffic.

```bash
docker compose --env-file .env.server --profile ops run --rm migrate
psql "$SS_MIGRATION_PSQL_URL" -v ON_ERROR_STOP=1 -f grants.sql
docker compose --env-file .env.server up -d
docker compose --env-file .env.server ps
```

Use `SS_MIGRATION_PSQL_URL` only in the administration session and only with a standard `postgresql` connection string. Grant database `CONNECT` to the runtime login if your database revokes it from `PUBLIC`. The runtime role can read membership and update jobs. The owner role remains available to the maintenance commands.

The edge strips browser-supplied `Authorization` and replaces the internal ingress credential on the identity-proxy route. OAuth2 Proxy authenticates the browser session and sends the authenticated ID token upstream. The API relies on that private proxy for signature verification and checks the issuer, audience, expiry and subject. Keep the upstream API behind this edge. The worker route has a distinct credential and a source CIDR restriction.

## Start workers and onboard users

On a dedicated worker VM, copy `worker.env.example` to a private `.env.worker`. Set the Docker socket group ID from `stat -c %g /var/run/docker.sock`. Pull the immutable scanner image with `docker pull <scanner-image-by-digest>` before starting the worker.

```bash
docker compose --env-file .env.worker -f worker.compose.yaml up -d
docker compose --env-file .env.worker -f worker.compose.yaml logs worker
```

Have each invited user sign in and copy the account ID shown on the organization access screen. Provision the account from the API host. Membership changes apply on the next request.

```bash
docker compose --env-file .env.server --profile ops run --rm admin organization acme 'Acme'
docker compose --env-file .env.server --profile ops run --rm admin member '<OIDC-subject>' acme member
docker compose --env-file .env.server --profile ops run --rm admin member '<reviewer-subject>' acme viewer
```

Schedule `docker compose --env-file .env.server --profile ops run --rm admin purge --days <your-retention>` through the host scheduler. This deletes expired terminal reports on the hosted database. Revoke membership with `admin revoke '<OIDC-subject>'`. Decide how retention applies to external backups before the pilot. The workers' repository snapshots reside in temporary volumes and the worker cleans up after each scan.

Run `docker compose --env-file .env.server --profile ops run --rm admin status` to check job counts, online workers, expired leases and the age of the oldest queued scan. This command emits aggregate JSON without customer repository names.

## Release acceptance

1. Sign in through the HTTPS hostname. Verify that a browser request with a forged `Authorization` or identity header and no session is routed to sign-in, and that the API and identity proxy ports cannot be reached directly from outside the host.
2. Create two organizations. Submit a public repo in each, observe a saved commit, and download the JSON report and SBOM. Use a known assessment ID from the other organization to verify that details and both exports return 404. Check that a `viewer` can read their organization's result and cannot submit scans.
3. Verify that the worker route is inaccessible from outside the configured CIDR, and that a worker with a wrong credential cannot claim a job. Check that the scan container has no access to the control plane, host socket, metadata or internal address space.
4. Stop a disposable staging worker during a job. After lease expiry, verify a second worker can claim it and the old lease cannot change the result. Jobs have two attempts and expired leases are 20 minutes. Rate limits are per organization with a shared queue ceiling. Monitor database availability, worker readiness, queue wait time, scan failure rate, and disk, memory and egress use.
5. Restore a staging backup and validate a rollback procedure before onboarding users. Keep the previous verified hosted image available for upgrades. For a first deployment, rehearse withdrawing the hosted endpoint and retaining the database. Exercise OAuth cookie expiry and credential rotation against your actual identity provider.

The local project tests can cover the hosted API using `python -m pytest backend/tests/test_hosted_assessment.py`. Set `SECURESPHERE_TEST_DATABASE_URL` only for a migrated disposable PostgreSQL instance to also exercise PostgreSQL transactions. The complete proxy, TLS, managed database and worker flow requires a staging environment under your control.
