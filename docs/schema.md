# plat JSON output schema

`plat <domain> -o json` and `plat <domain> -o ndjson` emit the unified
domain record as JSON; `plat <ip>` does the same for an IP network lookup,
and `plat <asn>` for an autonomous-system lookup. This schema is a public
API: a breaking change to any field's shape bumps `schemaVersion`. The
current version is **1**.

## Top-level shape

```json
{
  "schemaVersion": 1,
  "objectType": "domain",
  "input": "www.example.com",
  "summary": { "state": "locked", "expiresInDays": 214 },
  "domain": { "value": "example.com", "sources": ["registry-rdap"] },
  "handle": { "value": "2336799_DOMAIN_COM-VRSN", "sources": ["registry-rdap"] },
  "registrar": {
    "name": { "value": "Example Registrar, Inc.", "sources": ["registrar-rdap"] },
    "abuseEmail": { "value": "abuse@example-registrar.example", "sources": ["registrar-rdap"] }
  },
  "status": { "value": ["clientTransferProhibited"], "sources": ["registry-rdap"] },
  "created": { "value": "1995-08-14T04:00:00Z", "raw": "1995-08-14T04:00:00Z", "parsed": true, "sources": ["registry-rdap"] },
  "expires": { "value": "2026-08-13T04:00:00Z", "raw": "2026-08-13T04:00:00Z", "parsed": true, "sources": ["registry-rdap"] },
  "nameservers": { "value": ["a.iana-servers.net", "b.iana-servers.net"], "sources": ["registry-rdap"] },
  "conflicts": [],
  "redacted": [],
  "sources": [
    { "source": "registry-rdap", "ok": true, "notFound": false, "latencyMs": 89 },
    { "source": "registrar-rdap", "ok": true, "notFound": false, "latencyMs": 145 }
  ]
}
```

`objectType` is `"domain" | "ip" | "asn"` — always present, immediately
after `schemaVersion`. It's the discriminator telling consumers which
field set to expect in the rest of the record: a `"domain"` record follows
the domain shape below (`registrar`, `nameservers`, `expires`, `dnssec`,
`lifecycle`, ...); an `"ip"` record follows the [IP records](#ip-records)
shape instead (`startAddress`/`endAddress`, `cidr`, `org`, ...); an
`"asn"` record follows the [ASN records](#asn-records) shape
(`startAutnum`/`endAutnum`, `org`, ...). Adding `objectType` and later
adding the `"asn"` value were both purely additive changes —
`schemaVersion` stayed **1**.

`input` is the name exactly as it was given, on every record type, so a
result can be matched to its question: `www.example.com` gives a record for
`example.com`, and an IP address gives its netblock. The Go library omits it
for a `Result` with no `Input`.

`summary` is what plat concludes from a record rather than what a source
reported, so it has no `sources`. Each key is omitted when there is nothing
to conclude, and the whole object when all are. IP and ASN records have only
the last two:

- `state` is `locked` (a transfer, update, delete or renew lock) or `atRisk`
  (on hold, inactive or being deleted). `atRisk` wins when both apply.
- `expiresInDays` is the whole days from the time of the lookup until
  `expires`, rounded down: `0` in the last day, negative once expired.
- `sourcesFailed` is how many of `sources[]` failed: not `ok`, `notFound` or
  `unavailable`.
- `incomplete` is `true` when a failure may have cost something, so that a
  missing field or an empty `conflicts` proves nothing. It is omitted when
  the only failures are WHOIS servers whose RDAP counterpart answered, which
  is common.

## Field shapes

Every optional field (`domain`, `handle`, `registrar.*`, `status`,
`created`, `updated`, `expires`, `nameservers`, `dnssec`, `lifecycle`) is
**omitted entirely** from the output when no source contributed a value, or
— for `lifecycle`, a field plat derives rather than any source reporting
directly — when it isn't computable or doesn't apply. Never `null`, never
an empty object, simply absent. `jq '.expires.value'` on a record with no
expires data returns `null` (jq's normal behavior for a missing path), so
pipelines don't need to special-case absence.

- **String field** (`domain`, `handle`, `registrar.name`, `registrar.ianaId`, `registrar.url`, `registrar.abuseEmail`, `registrar.abusePhone`):
  ```json
  { "value": "<string>", "sources": ["<source-id>", ...] }
  ```
- **List field** (`status`, `nameservers`):
  ```json
  { "value": ["<string>", ...], "sources": ["<source-id>", ...] }
  ```
- **Bool field** (`dnssec`):
  ```json
  { "value": true, "sources": ["<source-id>", ...] }
  ```
- **Time field** (`created`, `updated`, `expires`):
  ```json
  { "value": "<RFC3339 string or null>", "raw": "<original string>", "parsed": true, "sources": [...] }
  ```
  `value` is `null` when the source's date string couldn't be parsed — `raw`/`parsed` always reflect the underlying source data so nothing is silently dropped. `created` keeps the highest-precedence source's value even when sources disagree (see `conflicts[]`), and `updated` is the most recent date any source gives. For `expires`, on a genuine conflict, `value` is the *earliest* disputed date rather than the highest-precedence one — showing more runway than actually exists is the riskier failure mode for an expiration date, so a conflicted `expires` conservatively assumes the sooner date. `sources` always reflects whichever sources actually agree with the returned `value`, not merely every source that reported something.
- **`registrar`** is an object of up to 5 string fields (`name`, `ianaId`, `url`, `abuseEmail`, `abusePhone`), each following the string-field shape above and each independently omittable. The whole `registrar` key is omitted only if every one of its sub-fields is absent.
- **`lifecycle`** — plat's own interpretation of where an expired gTLD domain sits in ICANN's Expired Registration Recovery Policy (ERRP) timeline, derived from `status`/`updated`/`expires` rather than reported directly by any source. Omitted for ccTLDs (which set independent policies this schema doesn't model), for all internationalized (IDN) TLDs in either Unicode or punycode form (since ccTLD/gTLD type can't be reliably distinguished without a TLD list), and for domains with no recognized lifecycle-relevant status:
  ```json
  {
    "stage": "redemptionGrace",
    "label": "Redemption Grace Period",
    "description": "This domain has expired and is no longer eligible for normal renewal. The registrant can still recover it by asking the registrar for a restore, typically for an added fee. If it isn't restored, the domain moves to Pending Delete and is later released for new registration.",
    "estimatedEndsBy": "2026-09-02T00:00:00Z",
    "estimateBasis": "Estimate based on ICANN's fixed 30-day Redemption Grace Period policy for gTLDs, calculated from this record's last-updated time. Actual timing is set by the registry/registrar and may be earlier."
  }
  ```
  `stage` is one of `autoRenewGrace`, `redemptionGrace`, `pendingRestore`, `pendingDelete`. `estimatedEndsBy`/`estimateBasis` are omitted together when no estimate could be computed (missing/unparsed anchor timestamp, or `pendingRestore`, which has no fixed or conventional duration to estimate from) — `estimatedEndsBy` is always explicitly an *estimate*, never a confirmed date; `estimateBasis` always states which policy or convention and anchor it was derived from, and whether that duration is ICANN-mandated (only Redemption Grace's 30 days actually is) or a common registry convention (Auto-Renew Grace's 45 days, Pending Delete's 5 days).
- **`conflicts[]`** — one entry per field where present sources disagreed:
  ```json
  { "field": "expires", "values": { "registry-rdap": "2026-08-13T04:00:00Z", "registry-whois": "2026-08-10" } }
  ```
  `"minor": true` marks a field where sources routinely differ and it seldom matters: `registrar.name`, `registrar.url`, `updated`, and the `registrar` or `org` abuse contacts. It is omitted on every other conflict, which is worth a look.
  Always fully populated regardless of the CLI's `--conflicts` flag, which only affects whether the human/plain renderers print this detail inline — it has no effect on machine output.
- **`redacted[]`** — one entry per field where a higher-precedence source's value was withheld — a redaction placeholder in its value, or an RDAP RFC 9537 `redacted` entry naming a field plat shows (the handle, the registrar's name or abuse contact). RFC 9537 entries for registrant and other contacts are not reported, since plat does not show contacts:
  ```json
  { "field": "registrar.name", "source": "registrar-rdap", "reason": "redacted" }
  ```
- **`sources[]`** — one entry per source actually attempted, always present (an empty array if literally nothing was attempted):
  ```json
  { "source": "registry-rdap", "ok": true, "notFound": false, "latencyMs": 89, "error": "timeout" }
  ```
  `error` is omitted when empty. `"unavailable": true` appears only on a source that has no service for this name -- a retired WHOIS, a TLD the server does not support, or a server that refuses every query. `error` then gives the reason. Such a source is left out when deciding whether the name exists: a free name is "not registered" on the remaining sources' word. The field is omitted otherwise, so records without one are unchanged. `source` is one of `registry-rdap`, `registrar-rdap`, `registry-whois`, `registrar-whois` — these full names are what every `sources` array uses throughout this schema, in JSON/NDJSON, always. The human/plain terminal views abbreviate them to 2-letter codes (`GR`/`RR`/`GW`/`RW`) purely for display, with a legend printed once per lookup; that abbreviation is a rendering choice, not part of this schema.

## IP records

`plat <ip-or-cidr>` emits an IP network record instead of a domain record
— same envelope, `"objectType": "ip"`, a disjoint field set. An IP
allocation is queried from the registry only (RDAP and WHOIS at the RIR
that holds the block); there is no registrar leg, so `sources[]` only ever
contains `registry-rdap`/`registry-whois` entries. `registrar`, `expires`,
`nameservers`, `dnssec`, and `lifecycle` never appear on an IP record —
those are domain-only concepts (a netblock has no registrar, no
expiration, no nameservers, no DNSSEC, and no ICANN expired-domain
lifecycle to interpret).

```json
{
  "schemaVersion": 1,
  "objectType": "ip",
  "handle": { "value": "NET-8-8-8-0-2", "sources": ["registry-rdap"] },
  "name": { "value": "GOGL", "sources": ["registry-rdap"] },
  "type": { "value": "DIRECT ALLOCATION", "sources": ["registry-rdap"] },
  "startAddress": { "value": "8.8.8.0", "sources": ["registry-rdap"] },
  "endAddress": { "value": "8.8.8.255", "sources": ["registry-rdap"] },
  "cidr": { "value": "8.8.8.0/24", "sources": ["registry-rdap"] },
  "ipVersion": { "value": "v4", "sources": ["registry-rdap"] },
  "country": { "value": "US", "sources": ["registry-whois"] },
  "org": {
    "name": { "value": "Google LLC", "sources": ["registry-whois"] }
  },
  "status": { "value": ["active"], "sources": ["registry-rdap"] },
  "registered": { "value": "2023-12-28T22:24:33Z", "raw": "2023-12-28T17:24:33-05:00", "parsed": true, "sources": ["registry-rdap"] },
  "conflicts": [],
  "redacted": [],
  "sources": [
    { "source": "registry-rdap", "ok": true, "notFound": false, "latencyMs": 120 }
  ]
}
```

- **String fields** (`handle`, `name`, `type`, `startAddress`, `endAddress`, `cidr`, `ipVersion`, `parentHandle`, `country`, `org.name`, `org.id`, `org.abuseEmail`, `org.abusePhone`): same string-field shape as the domain schema. `type` is the RIR's allocation/assignment type (e.g. ARIN's `DIRECT ALLOCATION`) — a source-reported classification, not a plat-derived one. `cidr` holds several blocks, separated by `, ` and in address order, when the range is not a single one (`135.186.0.0/15, 135.188.0.0/14, 135.192.0.0/14`). `startAddress`/`endAddress` are the netblock's first/last address, each independently omittable — the human/plain renderers combine them into a single `start - end` row, but the JSON schema keeps them as two separate fields.
- **Unallocated space**: LACNIC's RDAP returns a record for many addresses and AS numbers that nobody holds. `type.value` is then `"UNALLOCATED"` and `org.name` is LACNIC itself, and the lookup exits `0`. Check `type` before reading a record as proof that somebody holds the address.
- **List field** (`status`): same list-field shape as the domain schema — EPP-normalized where a status vocabulary applies, otherwise the source's own status strings.
- **Time fields** (`registered`, `updated`): same time-field shape as the domain schema (`value`/`raw`/`parsed`/`sources`). There is no `expires` — IP allocations don't expire the way domain registrations do.
- **`org`** is an object of up to 4 string fields (`name`, `id`, `abuseEmail`, `abusePhone`), each following the string-field shape above and each independently omittable — the IP-record analog of `registrar`. The whole `org` key is omitted only if every one of its sub-fields is absent.
- **`conflicts[]`**, **`redacted[]`**, **`sources[]`** — identical shapes and semantics to the domain schema above, just scoped to IP field names (e.g. `{"field": "org.name", ...}`) and, for `sources[]`, restricted to `registry-rdap`/`registry-whois` since there's no registrar leg to query.

## ASN records

`plat <asn>` (e.g. `plat AS15169`) emits an autonomous-system record
instead of a domain or IP record — same envelope, `"objectType": "asn"`,
a field set that's a sibling of the IP shape rather than a variant of it:
an ASN has a start/end autnum range instead of an address range or CIDR,
and has no IP version or parent handle. Like an IP allocation, an ASN is
queried from the registry (RIR) only — there is no registrar leg, so
`sources[]` only ever contains `registry-rdap`/`registry-whois` entries.
`registrar`, `expires`, `nameservers`, `dnssec`, and `lifecycle` never
appear on an ASN record, for the same reason they never appear on an IP
record.

```json
{
  "schemaVersion": 1,
  "objectType": "asn",
  "handle": { "value": "AS15169", "sources": ["registry-rdap"] },
  "name": { "value": "GOOGLE", "sources": ["registry-rdap"] },
  "type": { "value": "DIRECT ALLOCATION", "sources": ["registry-rdap"] },
  "startAutnum": { "value": "15169", "sources": ["registry-rdap"] },
  "endAutnum": { "value": "15169", "sources": ["registry-rdap"] },
  "country": { "value": "US", "sources": ["registry-whois"] },
  "org": {
    "name": { "value": "Google LLC", "sources": ["registry-whois"] },
    "id": { "value": "GOGL", "sources": ["registry-rdap"] },
    "abuseEmail": { "value": "network-abuse@google.com", "sources": ["registry-rdap"] },
    "abusePhone": { "value": "+1-650-253-0000", "sources": ["registry-rdap"] }
  },
  "status": { "value": ["active"], "sources": ["registry-rdap"] },
  "registered": { "value": "2000-03-30T00:00:00Z", "raw": "2000-03-30T00:00:00Z", "parsed": true, "sources": ["registry-rdap"] },
  "updated": { "value": "2024-03-15T18:02:11Z", "raw": "2024-03-15T18:02:11Z", "parsed": true, "sources": ["registry-rdap"] },
  "conflicts": [
    { "field": "org.abuseEmail", "values": { "registry-rdap": "network-abuse@google.com", "registry-whois": "abuse@google.com" } }
  ],
  "redacted": [
    { "field": "org.name", "source": "registry-rdap", "reason": "redacted" }
  ],
  "sources": [
    { "source": "registry-rdap", "ok": true, "notFound": false, "latencyMs": 120 },
    { "source": "registry-whois", "ok": true, "notFound": false, "latencyMs": 45 }
  ]
}
```

- **String fields** (`handle`, `name`, `type`, `startAutnum`, `endAutnum`, `country`, `org.name`, `org.id`, `org.abuseEmail`, `org.abusePhone`): same string-field shape as the domain schema. `type` is the RIR's allocation/assignment type — a source-reported classification, not a plat-derived one. LACNIC's RDAP autnum response populates it (e.g. `"DIRECT ALLOCATION"`, confirmed live against AS28573); WHOIS never does, since no RPSL or ARIN-style key maps to it, so `type` is present when a RIR's RDAP service reports one and absent otherwise. `startAutnum`/`endAutnum` are the AS number range's first/last autnum, each independently omittable — the human/plain renderers combine them into a single `start - end` row, but the JSON schema keeps them as two separate fields. Despite being numeric, both are encoded as JSON strings (matching `startAddress`/`endAddress` on IP records), not numbers.
- **Unallocated space**: LACNIC's RDAP returns a record for many addresses and AS numbers that nobody holds. `type.value` is then `"UNALLOCATED"` and `org.name` is LACNIC itself, and the lookup exits `0`. Check `type` before reading a record as proof that somebody holds the AS number.
- **List field** (`status`): same list-field shape as the domain schema — the RIR's own status vocabulary, passed through unchanged (there is no EPP-equivalent standard for autnum status).
- **Time fields** (`registered`, `updated`): same time-field shape as the domain schema (`value`/`raw`/`parsed`/`sources`). There is no `expires` — AS number assignments don't expire the way domain registrations do.
- **`org`** is an object of up to 4 string fields (`name`, `id`, `abuseEmail`, `abusePhone`), each following the string-field shape above and each independently omittable — identical in shape to an IP record's `org`. The whole `org` key is omitted only if every one of its sub-fields is absent.
- **`conflicts[]`**, **`redacted[]`**, **`sources[]`** — identical shapes and semantics to the domain schema above, just scoped to ASN field names (e.g. `{"field": "org.name", ...}`) and, for `sources[]`, restricted to `registry-rdap`/`registry-whois` since there's no registrar leg to query.

## `--raw`

Adding `--raw` includes each source's raw response payload as `sources[].raw`:

```json
{ "source": "registry-rdap", "ok": true, "raw": { "objectClassName": "domain", "ldhName": "EXAMPLE.COM", ... } }
```

For RDAP sources, `raw` is the actual response JSON embedded as-is (a JSON
object, not a string). For WHOIS sources, `raw` is the plaintext response
encoded as a JSON string, since WHOIS has no native JSON structure:

```json
{ "source": "registry-whois", "ok": true, "raw": "Domain Name: EXAMPLE.COM\nRegistrar: Example Registrar\n..." }
```

Without `--raw`, the `raw` key is omitted entirely from every source entry.

## NDJSON (`-o ndjson`)

For multiple domain arguments, each domain's record is written as one
compact JSON object per line (no pretty-printing, no blank lines between
records) — standard [NDJSON](http://ndjson.org/). `-o json` (the
single-object form) only accepts exactly one domain argument; use
`-o ndjson` for multiple.

## Errors in machine mode

If a domain can't be looked up at all (bad input, or no source returned
usable data), the error goes to **stderr**, not stdout, as:

```json
{ "error": "is not registered (checked: registry-rdap)", "code": "not_found", "domain": "example-nonexistent-xyz.com", "input": "www.example-nonexistent-xyz.com" }
```

`domain` is the name looked up and `input` the name as given. Match on
`code`: the text of `error` isn't part of the stability guarantee below.

| `code` | Exit code | Meaning |
|---|---|---|
| `not_found` | `1` | Every source that answered says the name is not registered |
| `invalid_input` | `2` | Not a name plat can look up (including reserved IPs, ASNs and TLDs), or a `--diff` snapshot that cannot be used |
| `restricted` | `3` | The registry reports the name as reserved, so it is neither registered nor free |
| `no_source` | `3` | There was no server to ask: none is listed, `--source` excluded it, or it has no service for the name |
| `lookup_failed` | `3` | Anything else, such as a timeout or an unreadable answer. The name may or may not be registered |

A later version may add a code; treat an unknown one as `lookup_failed`.

Errors about the invocation itself rather than any one name — an unknown
flag, `--concurrency 0`, an empty `--file` — have no `domain` to report.
They print as plain `plat: …` text on stderr and exit `2`.

stdout only ever contains successfully-rendered records in machine mode —
scripts consuming stdout never need to distinguish a partial/error object
from a real record.

## `--diff` output

`plat --diff before.json example.com -o json` emits a *different* document
from the record schema above: not a `Record`, but a report of what changed
between the saved snapshot and the fresh lookup. It carries its own
top-level `diffSchemaVersion`, versioned **independently** of the record
`schemaVersion` above — the record shape and the diff shape change for
different reasons, so a bump to one never forces a bump to the other. The
current diff schema version is **1**.

```json
{
  "diffSchemaVersion": 1,
  "name": "example.com",
  "changes": [
    {
      "key": "expires",
      "label": "Expires",
      "kind": "changed",
      "before": "2026-08-03T04:00:00Z",
      "after": "2027-08-03T04:00:00Z"
    },
    {
      "key": "nameservers",
      "label": "Nameservers",
      "kind": "listChanged",
      "addedItems": ["c.new.net"],
      "removedItems": ["a.old.net"]
    }
  ]
}
```

- `name` is the fresh lookup's own identity — domain name, CIDR, or AS
  handle — the same string that would appear as `domain`/`cidr`/`handle`
  in a plain (non-diff) record.
- `changes` is an array of change entries, one per field that differs
  between the snapshot and the fresh lookup, in the fresh lookup's
  canonical field order. It is `[]` (never `null`) when nothing changed —
  scripts can always safely index or iterate it without a nil check.
- Each change entry has:
  - `key` — the field's stable identifier, matching the record schema's
    own field names (`expires`, `nameservers`, `org.name`, ...).
  - `label` — the same human-readable label the human/plain renderers
    print for that field (`"Expires"`, `"Nameservers"`, ...).
  - `kind` — one of four values:
    - `"changed"` — a scalar field's value differs. `before`/`after` are
      both present.
    - `"added"` — the field was absent in the snapshot and present in the
      fresh lookup. Only `after` is present.
    - `"removed"` — the field was present in the snapshot and is absent
      in the fresh lookup. Only `before` is present.
    - `"listChanged"` — a list-valued field (`status`, `nameservers`)
      gained or lost items; reordering alone is not a change. Only
      `addedItems`/`removedItems` are present.
  - `before`/`after` — the scalar field's old/new value, present only for
    `kind: "changed"` (both) or the one side that has a value for
    `"added"`/`"removed"`. Omitted entirely (not empty-string) otherwise.
  - `addedItems`/`removedItems` — the list field's gained/lost entries,
    present only for `kind: "listChanged"`, sorted for deterministic
    output. Omitted entirely (not empty-array) when there's nothing on
    that side.
- `--diff` only compares field *values* — see `internal/diff`'s package
  doc comment for the deliberate scope of what values-only comparison
  does and doesn't catch when a source drops out between the two
  lookups.

## Stability policy

This schema is versioned via the top-level `schemaVersion` field (currently
`1`). Any backward-incompatible change — a field renamed, removed, or its
type changed — bumps `schemaVersion`. Purely additive changes (a new
optional field) do not require a version bump.
