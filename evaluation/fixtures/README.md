# Controlled fixture definitions

These files define evaluation inputs. They are not stored experiment results or
claims that a detector succeeded. The experiment runner copies `common/`, applies
one case's declared overlay or boundary mutation, and creates a separate local
Git repository under the evaluation state directory outside this checkout.

`manifest.json` identifies each case and its expected check. Keep expected
outcomes separate from observed results. A missing tool, unreachable advisory
service, failed installation or unsupported image is an environment failure,
not a successful detection and not a clean control result.

The secret template contains only a placeholder in the platform repository. The
runner generates an intentionally non-live token pattern in the fixture repo,
commits it there, and retains redacted scanner output. Do not insert real keys or
credentials into either the template or its generated repository.

The vulnerable dependency and image cases use a declared old package version as
an input. A run must confirm the actual advisory and, for the image case, its
blocking severity using the real pinned scanner and database. A version string
or expected outcome in the manifest is not evidence of a scanner finding.

Artifact alteration, image-base alteration and admission substitution are
explicit faults at their declared pipeline boundaries. Their repository contents
match the control; they do not pretend that a source file by itself contains an
altered signed wheel or an admission request. Never overwrite evidence, bypass a
gate or manufacture a passing release to reach a later boundary.

The small application and its test use Python's standard library. Its optional
HTTP process serves `/health` and contains no exploit. The application tests are
deliberately ordinary functional tests: they do not implement security scanning.
