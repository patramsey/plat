---
name: plat
description: Look up who owns a domain, IP address or ASN with the plat CLI (RDAP and WHOIS merged). Use for registrar, expiry, nameservers, DNSSEC, lock status, whether a domain is registered, or which network an IP belongs to.
---

# plat

Always pass `-o json` (one name) or `-o ndjson` (any number). Without it the
output is laid out for people.

```bash
plat example.com -o json
plat example.com 8.8.8.8 AS15169 -o ndjson
cat names.txt | plat - -o ndjson
```

A URL or subdomain is looked up as its registered domain. An ASN needs its
`AS` prefix.

## Reading a record

Records go to stdout, one JSON object per line, in input order.

- `input` is the name as you gave it. Match on this: `domain` may differ.
- `objectType` is `domain`, `ip` or `asn`, and decides the other keys.
- `summary.state` is `locked` or `atRisk` (on hold or being deleted). No key
  means neither.
- `summary.expiresInDays` is negative once the domain has expired.
- `summary.incomplete` means a source that matters failed. Say so, and do not
  read a missing field or an empty `conflicts` as a finding. Retrying may
  help. Without it, ignore failed entries in `sources[]`.
- Values are wrapped: `.registrar.name.value`, `.expires.value`,
  `.nameservers.value[]`, `.org.name.value`. An absent key means no source
  gave one, which is not the same as "no": without `dnssec`, say it is
  unknown.
- `.type.value` of `UNALLOCATED` on an IP or ASN record means nobody holds it.
  LACNIC returns such a record for much of its unused space, naming itself as
  the organization. Report it as unallocated, not as held by LACNIC.
- `conflicts[]` lists fields the sources disagree on. Mention those without
  `"minor": true`; the rest are routine differences.

## When a name fails

It has no record on stdout. It gets one JSON line on stderr, so keep stderr:

```json
{"error":"is not registered (checked: registry-rdap)","code":"not_found","domain":"example-free.com","input":"example-free.com"}
```

| `code` | Meaning | Do |
|---|---|---|
| `not_found` | Not registered | Report it. This is an answer, not a failure |
| `invalid_input` | Not a name plat can look up, or a private IP | Fix the name |
| `restricted` | Reserved by the registry | Report it. Not available to register |
| `no_source` | No server to ask | Do not retry |
| `lookup_failed` | Timeout or unreadable answer | Retry once, with `--timeout 15s`. Do not say the name is free |

Match on `code`, never on the wording of `error`. A mistake in the command
itself, such as an unknown flag, is a plain `plat: ...` line instead.

Exit codes: 0 found, 1 not registered, 2 bad input or flag, 3 lookup failed,
4 `--diff` found changes. With several names it is the highest, so use
`code` for each name.

## Useful options

- `--diff before.json example.com`: compare with a saved `-o json` record.
- `--source rdap`: skip WHOIS, which is slower.
- Pass many names to one command rather than running plat many times: it
  spaces out its queries so registries do not block you.

Every key is described in
[docs/schema.md](https://github.com/patramsey/plat/blob/main/docs/schema.md).
