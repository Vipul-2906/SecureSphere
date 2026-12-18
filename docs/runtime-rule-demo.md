# Runtime rule triggers

The rule pack is namespace scoped. The collector still requires authenticated,
fresh events and independently correlates Pod UID, container identity, release
annotation and image digest. A supplied event cannot choose another release to
revoke. Existing shell, executable-write and privileged-container rules remain.

Use these commands from the project root after a clean verified application is
deployed in the dedicated integration cluster. The helper checks the owned
cluster/state, saved Pod UID, exact image and hardened non-root security context,
then invokes Python directly in that Pod. It does not apply manifests, change
security settings, execute a shell or restart sensors.

| Added rule | Safe trigger | Expected syscall behavior |
| --- | --- | --- |
| Sensitive File Write Attempt | `python scripts/runtime_rule_demo.py sensitive-write` | Opening `/etc/shadow` for writing is denied; no bytes are written. |
| Service Account Token Read Attempt | `python scripts/runtime_rule_demo.py token-read` | Opens the standard token path without reading token bytes; missing/denied opens are intentional signals. |
| Unexpected TCP Connection | `python scripts/runtime_rule_demo.py tcp-connect` | Creates a short successful connection to its own loopback port 4444, with no data or external destination. |
| Root UID Switch Attempt | `python scripts/runtime_rule_demo.py root-uid` | Non-root `setuid(0)` fails with EPERM under dropped capabilities. |

The prohibited TCP ports are a deliberately narrow demo policy, not general
network anomaly detection. The attempt rules report suspicious attempts even
when the hardened workload prevents the action. Successful executable writes and
privileged execution are separate existing rules; the demo does not weaken the
workload to make them possible.

Each accepted event permanently revokes its image digest for subsequent
admission. Use a newly built release/digest for an independent revocation demo;
do not delete or edit earlier revocations. The command's stdout is not a Falco
result: inspect the actual runtime evidence, matching rule, event time, workload
identity and the subsequent admission denial.

Native pinned-Falco compilation/inventory output is retained under
[raw/phase2/falco](https://github.com/Vipul-2906/SecureSphere/tree/56dfb83737bf07acd450eb3a1a16fc63f4416c56/docs/evaluation/raw/phase2/falco). PostgreSQL/OPA tests use a
controlled Pod reader and are explicitly distinct from live sensor evidence:
[targeted checks](https://github.com/Vipul-2906/SecureSphere/blob/56dfb83737bf07acd450eb3a1a16fc63f4416c56/docs/evaluation/raw/tests/phase-2-falco-targeted/pytest.log).
These new triggers have **not run against a live sensor in this environment**
at this phase; the exact commands above are the demo-laptop reproduction path.
