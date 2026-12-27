# Security

Fiere authenticates machines, not application users. Verify peer fingerprints independently before pairing. Restrict publication and local group membership; applications must authenticate and authorize their own clients. Discovery is untrusted. Use a firewall appropriate to your network.

Report suspected vulnerabilities privately to the maintainer through GitHub private vulnerability reporting if enabled. Otherwise request a private contact channel without disclosing exploit details in a public issue. Include affected commit/version, impact, prerequisites and a minimal reproduction with secrets removed. Do not post identity keys, credentials or private trust records.

Physical commissioning is pending; no production security assurance is claimed. See [architecture](docs/architecture.md) for trust boundaries and failure behaviour.
