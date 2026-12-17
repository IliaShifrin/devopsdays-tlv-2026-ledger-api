package lab.gate

import rego.v1

default allow := false

allow if count(deny) == 0

# helper: verified evidence records for a kind
ev(kind) := [e |
	some e in input.evidence
	e.kind == kind
	e.verified == true
]

# (1) no verified build-identity
deny contains "no verified build-identity evidence" if {
	count(ev("build-identity")) == 0
}

# (2) build-identity signatureVerified is false
deny contains "build-identity signatureVerified is false" if {
	some e in ev("build-identity")
	e.predicate.signatureVerified != true
}

# (3) build-identity tree does not match expected_tree
deny contains "build-identity tree does not match expected_tree" if {
	some e in ev("build-identity")
	e.predicate.tree != input.expected_tree
}

# (4a) no verified unit-test evidence
deny contains "no verified unit-test evidence" if {
	count(ev("unit-test")) == 0
}

# (4b) unit-test has failures
deny contains "unit-test has failures" if {
	some e in ev("unit-test")
	e.predicate.failed > 0
}

# (5) STAGING: no verified security-scan evidence
deny contains "no verified security-scan evidence (required for STAGING)" if {
	input.stage == "STAGING"
	count(ev("security-scan")) == 0
}

# (5b) STAGING: security-scan has critical findings
deny contains "security-scan has critical findings" if {
	input.stage == "STAGING"
	some e in ev("security-scan")
	e.predicate.critical > 0
}

# (6) PROD: release-approval with required role
required_role := "Release Manager"

deny contains "no release-approval evidence with required role (required for PROD)" if {
	input.stage == "PROD"
	count([a | some a in ev("release-approval"); a.predicate.role == required_role]) == 0
}
