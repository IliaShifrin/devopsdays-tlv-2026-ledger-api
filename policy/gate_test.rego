package lab.gate

import rego.v1

# --- helpers ---

good_build_identity := {
	"kind": "build-identity",
	"verified": true,
	"signer": "test",
	"predicate": {"signatureVerified": true, "tree": "abc123"},
}

good_unit_test := {
	"kind": "unit-test",
	"verified": true,
	"signer": "test",
	"predicate": {"failed": 0},
}

good_security_scan := {
	"kind": "security-scan",
	"verified": true,
	"signer": "test",
	"predicate": {"critical": 0, "high": 0},
}

# --- DEV: allow when build-identity and unit-test are present and clean ---

test_allow_dev if {
	allow with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test],
	}
}

# --- DEV: deny when no build-identity ---

test_deny_no_build_identity if {
	"no verified build-identity evidence" in deny with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_unit_test],
	}
}

# --- DEV: deny when signatureVerified is false ---

test_deny_signature_not_verified if {
	"build-identity signatureVerified is false" in deny with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [
			object.union(good_build_identity, {"predicate": {"signatureVerified": false, "tree": "abc123"}}),
			good_unit_test,
		],
	}
}

# --- DEV: deny when tree mismatch ---

test_deny_tree_mismatch if {
	"build-identity tree does not match expected_tree" in deny with input as {
		"stage": "DEV",
		"expected_tree": "different_tree",
		"evidence": [good_build_identity, good_unit_test],
	}
}

# --- DEV: deny when no unit-test ---

test_deny_no_unit_test if {
	"no verified unit-test evidence" in deny with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity],
	}
}

# --- DEV: deny when unit-test has failures ---

test_deny_unit_test_failures if {
	"unit-test has failures" in deny with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [
			good_build_identity,
			object.union(good_unit_test, {"predicate": {"failed": 2}}),
		],
	}
}

# --- STAGING: allow when build-identity, unit-test, and security-scan present and clean ---

test_allow_staging if {
	allow with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, good_security_scan],
	}
}

# --- STAGING: deny when no security-scan ---

test_deny_staging_no_security_scan if {
	"no verified security-scan evidence (required for STAGING)" in deny with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test],
	}
}

# --- STAGING: deny when security-scan has critical findings ---

test_deny_staging_critical_findings if {
	"security-scan has critical findings" in deny with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [
			good_build_identity,
			good_unit_test,
			object.union(good_security_scan, {"predicate": {"critical": 1, "high": 0}}),
		],
	}
}

# --- PROD: allow when release-approval has required role ---

good_release_approval := {
	"kind": "release-approval",
	"verified": true,
	"signer": "test",
	"predicate": {"role": "Release Manager", "approver": "Rita", "ticket": "CHG0001"},
}

test_allow_prod if {
	allow with input as {
		"stage": "PROD",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, good_security_scan, good_release_approval],
	}
}

# --- PROD: deny when no release-approval with required role ---

test_deny_prod_no_approval if {
	"no release-approval evidence with required role (required for PROD)" in deny with input as {
		"stage": "PROD",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, good_security_scan],
	}
}

# --- PROD: deny when release-approval has wrong role ---

test_deny_prod_wrong_role if {
	"no release-approval evidence with required role (required for PROD)" in deny with input as {
		"stage": "PROD",
		"expected_tree": "abc123",
		"evidence": [
			good_build_identity,
			good_unit_test,
			good_security_scan,
			object.union(good_release_approval, {"predicate": {"role": "Developer", "approver": "Dev", "ticket": "CHG0001"}}),
		],
	}
}
