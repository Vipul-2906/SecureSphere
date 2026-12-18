# SecureSphere viva demo runbook

This runbook targets a 10–12 minute presentation after images, databases, and the
dedicated Kind cluster have been provisioned and warmed. The minutes below are a
speaking/demo budget, not measured command durations. First startup can take much
longer; do not count a cold image download as a timed presentation step.

The live platform records eight evidence stages: `source`, `dependency`, `sbom`,
`build`, `signing`, `container`, `deployment`, and `runtime`. The first six are
the trusted verification runner; deployment admission and runtime revocation are
later records in the same reporting store. A completed run alone does not grant
deployment authority.

## Before the presentation

Use a local demo repository generated from the checked-in harmless fixture. It
has a clean branch and an unreferenced commit containing a deterministic,
synthetic secret pattern. Keeping that commit unreferenced prevents the clean
branch's history scan from including it. It also packages a minimal harmless
`/health` app for deployment; the repository assessment path does not execute
it. It contains no real credential. Create it once:

```text
python scripts/prepare_demo_repo.py
```

The default location is `../.securesphere-demo-app`, outside this checkout. Do
not overwrite an existing directory; pass a new `--directory` if needed. Start a
new terminal in the project root and configure the environment for the process
and its Compose children.

PowerShell:

```powershell
$env:SECURESPHERE_SOURCE_PATH = (Resolve-Path ..\.securesphere-demo-app).Path
$env:SECURESPHERE_LOCKFILE_RELATIVE = 'backend/requirements.txt'
python scripts/preflight.py
python start.py --full --no-browser
python scripts/preflight.py
```

Bash (Linux/macOS):

```bash
export SECURESPHERE_SOURCE_PATH="$(realpath ../.securesphere-demo-app)"
export SECURESPHERE_LOCKFILE_RELATIVE=backend/requirements.txt
python scripts/preflight.py
python start.py --full --no-browser
python scripts/preflight.py
```

The first preflight may report the Kind cluster as missing. Resolve any other
failure before starting. `start.py --full` uses Compose project
`securesphere-integration`, host ports `18000`, `19090`, and `13000`, and Kind
cluster `securesphere-integration` with registry port `15010`. It does not use
the existing Compose project `securesphere` or host API port `8000`. Never run
`docker compose down`, `kind delete cluster`, or volume cleanup commands as a
demo reset. If a named resource exists with foreign ownership, stop and
investigate rather than adopting or deleting it.

Expected readiness includes `Repository workspace ready` during the assessment
profile and then `Six-stage runner connected over mTLS` during full-profile
provisioning, followed by the local admission/runtime cluster message. The
preflight should report all checks passing after provisioning. Its version check
reads the pinned versions from the checksum-verified Dockerfile; the trusted
image installs those exact binaries.

Keep the generated `.env`, reporting token, private signing key, and runner
credentials off-screen. The dashboard is read-only and uses the separate
reporting token. Open `http://127.0.0.1:18000/dashboard/`.

## Timed presentation (10–12 minutes)

### 0:00–1:00 — Scope and live readiness

Run `python scripts/preflight.py` in the already provisioned terminal. Show the
pass/fail list without opening `.env`. Explain that a no-alert observation is
not proof of sensor coverage. The app is a local prototype, not a production
release service.

### 1:00–3:30 — Clean source and six verification stages

Confirm the fixture is on its clean branch, then run:

```text
python deployment/local_stack.py run
```

Expected output is a `completed` run with `allow`, followed by deployment output
including an immutable registry digest, one Pod UID, and the observed image ID.
If a stage warns or fails, present that actual result; do not substitute a
fixture result. In the dashboard, open the run and show source commit, dependency
lock, both SBOM formats, build, offline artifact signature/provenance, and final
image scan. Point out the policy decision and its evidence links.

### 3:30–5:30 — Secret gate and OPA reason

In another terminal, switch to the seeded commit hash written by
`prepare_demo_repo.py`, then run the verification-only path.

PowerShell:

```powershell
$seededCommit = (Get-Content ..\.securesphere-demo-app-seeded-commit.txt -Raw).Trim()
$demoPath = (Resolve-Path ..\.securesphere-demo-app).Path
git -c "safe.directory=$demoPath" -C $demoPath switch --detach $seededCommit
python deployment/local_stack.py verify
```

Bash:

```bash
demo_path="$(realpath ../.securesphere-demo-app)"
seeded_commit="$(cat ../.securesphere-demo-app-seeded-commit.txt)"
git -c "safe.directory=$demo_path" -C "$demo_path" switch --detach "$seeded_commit"
python deployment/local_stack.py verify
```

Expected result: the source stage fails and the run is denied before later
verification/build stages. Show the recorded source finding and policy reason in
the dashboard. Never print or copy the seeded value. Restore the clean branch
and create a fresh verified deployment before continuing:

PowerShell:

```powershell
$demoPath = (Resolve-Path ..\.securesphere-demo-app).Path
git -c "safe.directory=$demoPath" -C $demoPath switch demo-clean
python deployment/local_stack.py run
```

The recorded rehearsal denied the seeded commit at the source stage with one
finding. Restoring the clean branch produced a fresh allowed six-stage run and
deployment.

Bash:

```bash
demo_path="$(realpath ../.securesphere-demo-app)"
git -c "safe.directory=$demo_path" -C "$demo_path" switch demo-clean
python deployment/local_stack.py run
```

### 5:30–6:00 — Post-signing artifact tampering

Run the controlled tamper demonstration:

```text
python scripts/demo_artifact_tamper.py
```

This copies the latest signed release into a unique temporary directory in the
integration artifact store, appends bytes to the copied artifact, and invokes
the real signing verifier inside the trusted runner. The rehearsal returned
`artifact_size_mismatch`; it confirmed the original artifact was unchanged and
removed the temporary copy. It does not alter stored evidence.

### 6:00–6:30 — Different digest at admission

Run the read-only adversarial admission preflight:

```text
python scripts/demo_digest_mismatch.py
```

Expected result is `deny` with the returned reason code for an image digest that
differs by one hex digit from the recorded approved digest. This is a dry-run
request; it does not claim that the substituted image exists and creates no
workload.

### 6:30–8:30 — Workload and runtime trust withdrawal

The preceding `run` command admitted the exact scanned digest. Show the saved
namespace, Pod UID, and observed `imageID` in the dashboard. Trigger one
documented, harmless rule in that same hardened Pod; for example:

```text
python scripts/runtime_rule_demo.py root-uid
```

Then let the integration helper observe the actual authenticated sensor event,
record trust withdrawal, and check subsequent admission:

```text
python deployment/local_stack.py exercise-runtime
```

The helper's expected output includes `release_trust: untrusted` and
`subsequent_admission: denied runtime_image_untrusted`. Inspect the persisted
runtime evidence and rule identity in reporting. If no correlated event arrives,
show the failure and do not describe it as a successful runtime detection.

### 8:30–9:15 — Append-only audit and immutability

Show the recorded audit events for the run in the dashboard. Then run the
guarded, rollback-only database demonstration:

```text
python scripts/demo_immutability.py
```

Expected output confirms that the dedicated integration database's trigger
rejected an attempted `UPDATE` of a finalized policy decision. The helper
selects the database only by Compose project/service labels and wraps the
attempt in a transaction; the connection rolls it back after rejection.

### 9:15–10:00 — Limits and questions

State that workflow identity and a transparency log are not verified, runtime
coverage has not been established continuously, and the prototype has no
production PKI or multi-operator authorization. The installed-distribution
comparison is bounded metadata evidence, not exhaustive image parity. No
finding applies only to the inputs and tools displayed.

Allow the remaining two minutes for questions or one honest failure/result
review. Do not claim an alert, severity, or duration that was not observed in
this run.

## Offline REPLAY fallback

After a complete live flow has persisted all eight stages, export its safe
reporting projection while the integration API is available:

```text
python scripts/export_replay.py --output replay-securesphere.json
```

The exporter refuses incomplete runs and bundles only reporting summaries,
timestamps, stage statuses, and audit event names. It does not export credentials
or full finding payloads. Keep this JSON with the presentation backup. If Docker
or the network is unavailable, open `scripts/replay-viewer.html`, choose the
bundle, and keep the orange **REPLAY · READ ONLY** label visible. The page is
local and makes no API requests; it preserves event timestamps and explicitly
says the bundle does not establish current trust, admission, or sensor health.

No replay bundle is checked in. Do not manufacture one or call historical data
live. Export fails until a real integration run contains all eight persisted
stages.

## Backup screen recording

1. Complete the live run first and save the replay bundle. Confirm that the
   dashboard is on the intended run and that no credentials or token fields are
   visible.
2. Record the entire screen at 1080p, with system audio disabled unless the
   narration needs it. Close unrelated tabs, terminals, notifications, and
   credential managers.
3. Start recording before the preflight/readiness screen. Capture the clean
   allow, seeded-secret deny, changed-digest deny, real runtime event and
   subsequent admission deny, audit history, and rejected mutation attempt.
4. If a live dependency, image scan, or Falco event fails, leave that failure in
   the recording and narrate its effect. Do not edit it into a pass.
5. Stop only after showing the limits and final reporting view. Save the original
   recording and a copy on separate storage; review it once for accidental
   credential exposure. If live operation fails during the viva, record that
   fact verbally and switch to the visibly labelled REPLAY file.

## Current rehearsal record

The final 8 December 2026 rehearsal passed **13 of 13 preflight checks** and
recorded the exact-image deployment, runtime trust withdrawal, audit immutability
check, and eight-stage replay export. Check the actual output on your host before
starting a new demonstration. See the [final status](../FINAL_STATUS.md) and
[preflight output](https://github.com/Vipul-2906/SecureSphere/blob/56dfb83737bf07acd450eb3a1a16fc63f4416c56/docs/evaluation/raw/phase3/preflight-final.txt).
