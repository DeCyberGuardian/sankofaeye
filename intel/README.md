# intel/: Threat database notes

## Verifying a threat actor (`wa_threatdb.json`)

A threat actor appears in client reports only when **all three** are set:
`source_url`, `source_date` and `source_verified: true`. Any other actor is
left out, and the scan log records it, for example:

    [WA ThreatDB] Omitted 3 actor(s) from client report: OPERA1ER (missing source_date); …

To verify an actor:

1. Open `source_url`. If it is empty, find a primary source such as a vendor
   report, a government advisory or MITRE ATT&CK.
2. Check that the source supports the card text: `description`,
   `ghana_notes`, `target_sectors`, `target_countries` and `primary_ttps`.
   Edit or remove any claim the source does not support.
3. Set `source_date` to the source's publication date (`YYYY-MM-DD`).
4. Set `confidence` to `high`, `medium` or `low`, based on how directly the
   source supports the Ghana / West Africa claims.
5. Set `source_verified` to `true`.

Never fill these fields from memory or by guessing. Leave them empty until
the source has been read.

`source_url` was prefilled from each actor's existing `references` entry where
there was one. These URLs have **not** been verified.

## Relevance signals

An actor that is verified is still listed only when one of its
`relevance_signals` is found in that scan's findings. The signals are
computed in `finding_signals()` in `wa_threatdb_module.py`:

`swift_ebanking_subdomain`, `momo_exposure`, `mail_exposure`, `weak_dmarc`,
`lookalike_domains`, `remote_access_exposed`, `known_cves`,
`credential_exposure`, `web_defacement_surface`.

## Illustrative patterns

Lookalike examples in actor text use generic patterns such as
`<bank>-<country>-login.<tld>`. They never use real domain names.
