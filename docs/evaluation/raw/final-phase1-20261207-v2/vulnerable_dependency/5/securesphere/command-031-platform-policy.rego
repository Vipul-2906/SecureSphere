package securesphere

import rego.v1

reasons contains sprintf("missing_evidence:%s", [stage]) if {
    some stage in input.required_stages
    count([item | some item in input.evidence; item.stage == stage]) == 0
}

reasons contains sprintf("duplicate_evidence:%s", [stage]) if {
    some stage in input.required_stages
    count([item | some item in input.evidence; item.stage == stage]) > 1
}

reasons contains sprintf("failed_stage:%s", [item.stage]) if {
    some item in input.evidence
    item.status == "fail"
}

reasons contains sprintf("invalid_status:%s", [item.stage]) if {
    some item in input.evidence
    not item.status in {"pass", "warn", "fail"}
}

reasons contains "run_identity_mismatch" if {
    some item in input.evidence
    item.run_id != input.run_id
}

reasons contains sprintf("stage_execution_error:%s", [error.stage]) if {
    some error in input.errors
}

reasons contains "artifact_signatures_not_verified" if {
    some item in input.evidence
    item.stage == "signing"
    not item.signatures_verified
}

reasons contains "image_artifact_binding_missing" if {
    some item in input.evidence
    item.stage == "container"
    not item.image_bound
}

reasons contains "unknown_vulnerability_severity" if {
    some item in input.evidence
    item.stage == "container"
    item.severity_counts.UNKNOWN > 0
}

reasons contains "invalid_container_counts" if {
    some item in input.evidence
    item.stage == "container"
    some severity in {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}
    not valid_count(object.get(item.severity_counts, severity, null))
}

valid_count(value) if {
    is_number(value)
    value >= 0
    floor(value) == value
}

reasons contains sprintf("container_severity:%s", [severity]) if {
    some item in input.evidence
    item.stage == "container"
    some severity in input.block_severities
    item.severity_counts[severity] > 0
}

decision := {"allow": count(reasons) == 0, "reasons": sort(reasons)}

reasons contains "deployment_authority_missing" if {
    some item in input.evidence
    item.stage == "deployment"
    not item.deployment_authorized
}
