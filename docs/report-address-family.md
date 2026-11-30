# Report address-family metadata

Markdown, HTML, and PDF reports add an `address_family` column when a report
section contains a literal `ip_address` or `IP Address` field.

Values use the same lower-case contract as the API:

- `ipv4` for a value parsed as an IPv4 address.
- `ipv6` for a value parsed as an IPv6 address, including scoped IPv6 literals
  accepted by Python's standard IP-address parser.
- `unknown` when a historical or malformed value is not a literal IP address.

The report builder derives this label from the stored address with Python's
`ipaddress` module. It does not resolve hostnames, infer a family from a port,
or treat a CIDR/network target as an individual host address. The source
DataFrames are copied before the derived column is added, so callers' data is
not mutated.

This is presentation metadata only. It does not enable IPv6 CIDR discovery,
change authorization or scan scope, add probes, or retain packet payloads.
IPv6 CIDR discovery remains a separate design decision requiring explicit
interface/scope and authorization semantics.
