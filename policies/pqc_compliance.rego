package cbom.pqc

import rego.v1

# NIST SP 800-131A Rev. 2 / FIPS 203-205 / CNSA 2.0 compliance policy for CycloneDX 1.6 CBOMs.

broken_primitives := {
	"md5",
	"sha1",
	"sha-1",
	"des",
	"3des",
	"desede",
	"rc4",
	"arc4",
	"arcfour",
	"rc2",
	"blowfish",
	"idea",
	"sslv2",
	"sslv3",
	"tls-1.0",
	"tls-1.1",
	"tlsv1.0",
	"tlsv1.1",
}

quantum_vulnerable_primitives := {
	"rsa",
	"ecdsa",
	"ecdh",
	"ecdhe",
	"ed25519",
	"ed448",
	"x25519",
	"x448",
	"dsa",
	"dh",
	"diffie-hellman",
}

component_pqc_status(comp) := status if {
	some prop in comp.properties
	prop.name == "pqc:status"
	status := prop.value
}

violations contains finding if {
	some comp in input.components
	comp.type == "cryptographic-asset"
	status := component_pqc_status(comp)
	status == "broken"
	finding := {
		"id": sprintf("opa_broken_%s", [lower(comp.name)]),
		"severity": "HIGH",
		"component": comp.name,
		"standard": "NIST SP 800-131A Rev. 2",
		"message": sprintf("Disallowed or broken cryptographic asset: %s", [comp.name]),
	}
}

violations contains finding if {
	some comp in input.components
	comp.type == "cryptographic-asset"
	status := component_pqc_status(comp)
	status == "quantum-vulnerable"
	finding := {
		"id": sprintf("opa_pq_vuln_%s", [lower(comp.name)]),
		"severity": "LOW",
		"component": comp.name,
		"standard": "NIST IR 8547 / FIPS 203-205",
		"message": sprintf("Quantum-vulnerable cryptographic asset requires migration plan: %s", [comp.name]),
	}
}
