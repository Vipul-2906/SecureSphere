# Integration deployment isolation correction

The reported bug was valid. The previous launcher inspected the globally named
`securesphere-api`, adopted its Compose project label, and used that identity for
later Compose and database operations. That could target an existing installation.

## Corrected resource boundaries

| Resource | Isolated integration |
| --- | --- |
| Compose project | `securesphere-integration`, explicitly pinned on every Compose command |
| API discovery | Exact Compose project/service labels, one non-oneoff container, verified full container ID |
| Host API | `127.0.0.1:18000` (container port remains `8000`) |
| Database | Own `db` service and verified project-owned network; own `securesphere-integration_postgres-data` volume |
| Monitoring | Prometheus `19090`; Grafana `13000` |
| Kind / registry | `securesphere-integration`; `securesphere-integration-registry`; registry host port `15010` |
| Private state | `../.securesphere-integration`; legacy or unowned state is refused |
| Built image tags | `securesphere-integration-` prefix |
| Assessment temporary resources | `securesphere-integration-assessment-` prefix plus integration ownership label |

The API has no fixed `container_name`. `api_env()`, `check_runner()`,
`api_request()`, `ensure_idle()` and cluster provisioning use the integration's
identity. No helper falls back to the old global API name or derives its project
from an arbitrary existing container. API requests verify the published loopback
binding and refuse redirects before sending credentials.

Resolved Compose configuration rejects external/legacy networks and data volumes,
global container names, old host ports and external database endpoints. Existing
same-named resources with foreign ownership labels are refused. Cluster
provisioning validates the API, database and network before registry or database
mutations; cluster stopping validates both owned resources before stopping either.
Container operations use verified full IDs. Temporary-resource cleanup also
excludes legacy and foreign assessment resources.

Fresh state is marked with its integration ownership before provisioning so an
interrupted setup can resume. Existing private state, source `.env` settings,
databases and volumes are not automatically migrated, renamed or deleted.

## Validation

The isolation correction was checked with mocked Docker/HTTP regression tests,
real OpenSSL tests and read-only Compose rendering/Docker inspection. No new
integration deployment was started, and neither stack was stopped or rebuilt
during this correction. The regression suite covers the reported neighbouring
`securesphere` stack, poisoned state, ambiguous discovery, foreign volumes and
networks, wrong database selection and cluster ownership.

Read-only rendering with ambient `COMPOSE_PROJECT_NAME=securesphere` and an
unrelated `COMPOSE_FILE` still selected the integration project, ports and named
volumes. Before/after inspection confirmed unchanged protected metadata for
**10 existing containers and 4 existing project volumes** on this workstation.
This verifies resource identities and the absence of deployment mutations; it
does not claim to compare live database contents byte for byte.

The final targeted run passed **198 tests with no failures or skips**: 77
isolation cases, 82 assessment-engine cases, eight real OpenSSL cases and 31
runner cases. Earlier live project validation is historical and does not imply
that this isolated deployment has already been run.

## Using the corrected branch

Run `python start.py` from the updated checkout and open
`http://127.0.0.1:18000/scan/`. Use `python start.py --full` for the separate
trusted release profile. Retain the fresh default integration state directory;
do not pass the existing installation's state directory to `--state-directory`
or copy its `settings.json`. The existing `securesphere` project and its evidence
remain in their original resources.
