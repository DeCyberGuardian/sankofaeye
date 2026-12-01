# Executive Exposure Check: Plan (no code)

**Status:** plan for review. Nothing in this document is built yet.
**Operator:** [OPERATOR] (see [section 2](#2-who-operates-this-service)). **Drafted:** 2026-11-29.
**Readers:** the product owner, a legal reviewer (Ghana data protection), and the developers
who will build it.

Items marked **⚖ LEGAL REVIEW** need a lawyer's sign-off before build or launch. They are
also collected in [section 19](#19-legal-review-checklist).

---

## 1. Purpose and scope

A company asks SankofaEye whether its senior executives' **corporate e-mail addresses**
appear in breach data, infostealer logs or pastes. These are the most common starting points
for business e-mail compromise and account takeover.

The design rule: **this checks a person, so the person decides.**
- Nothing is checked about an executive until that executive personally confirms, from their
  own mailbox.
- The executive sees the detail.
- By default the company sees only **aggregate** results for the group. It sees an
  individual's tier only if that executive explicitly opts in.

**In scope:** one corporate e-mail address per executive, on a domain the company has proved
it controls. Three checks only: breach, paste and infostealer exposure of that address
([section 7](#7-what-is-checked)).

**Out of scope, and never built:** personal e-mail addresses, home address, family members,
phone numbers, location, social-media profiles or scraping, photos, financial data, or any
check run without the executive's consent ([section 8](#8-what-is-never-collected)).

---

## 2. Who operates this service

**⚖ LEGAL REVIEW:** fill in and confirm every field below before build. Everywhere else in
this document, **[OPERATOR]** means the entity named here.

| Field | Value |
|---|---|
| Legal entity operating the service, **the data controller** | **[OPERATOR]**: [registered legal name, company registration number] |
| Registered address | [OPERATOR ADDRESS] |
| General contact | [OPERATOR CONTACT]: e-mail / phone for the service |
| Privacy contact (data-protection queries and requests) | [PRIVACY CONTACT]: e-mail, plus the named person or role responsible for data protection |
| Data Protection Commission (Ghana) registration | [NEEDED? YES / NO] [registration number and expiry, if registered] |

**Questions for the legal reviewer:**
- **Controller or processor:**
  - Is [OPERATOR] the **controller** for executives' exposure data? The executive consents to
    [OPERATOR] directly, and the company never sees the detail.
  - What is the client company: a recipient of aggregate results, a joint controller, or
    something else?
  - Set the company's obligations out in the engagement contract.
- **Registration:**
  - Does [OPERATOR] need to register (or update an existing registration) with the Data
    Protection Commission to cover this processing purpose before launch?
  - Does the client company need to do anything on its side?
- **Processors used by [OPERATOR]:** the SMTP provider and the hosting provider. Data
  processing terms are needed with each.

These values appear in the privacy notice ([section 13](#13-privacy-notice-shown-on-the-consent-page))
and the privacy policy. They must be filled in before any notice version is published.

---

## 3. Roles

| Role | Who | Can do |
|---|---|---|
| **Operator staff** | [OPERATOR] staff (existing SankofaEye admin, `ADMIN_EMAILS`) | Issue and revoke engagement codes; see audit logs (no results) |
| **Company admin** | A logged-in SankofaEye user at the client company | Redeem a code, verify the domain, invite executives, see **aggregate results**, plus individual tiers of executives who opted in |
| **Executive** | The person being checked; needs no SankofaEye account | Read the notice, consent or decline, choose whether to share their tier, see their own detail, withdraw, delete |

---

## 4. End-to-end flow

**Update 2026-11-30: the operator-managed flow is the default.** Built in phase D2:

1. Operator staff create the engagement on `/admin/engagements`. They enter the company
   contact's work address and the executives' work addresses. All addresses must be on the
   engagement domain or its subdomains. Free-mail addresses and bare public suffixes such as
   `gov.gh` are rejected.
2. The contact receives **one** e-mail listing the addresses, with a single-use 7-day link.
   - **"Confirm and authorise"** records the authorisation: time, notice version and IP hash.
     It also marks the domain verified by `contact_mailbox`.
   - **"This is wrong"** cancels the engagement, sends nothing to anyone, and alerts the
     operator.
3. Only after confirmation are the consent e-mails sent to the executives. The contact receives
   a progress link that shows counts only.

The code + DNS TXT route below remains as an optional **self-service** alternative, with
verification method `dns_txt` and the TXT record re-checked before each invite batch. Every
e-mailed link is built from `PUBLIC_BASE_URL`.

The self-service flow:

```
Operator staff ──issues──▶ engagement code (shown once)
                                  │
Company admin ──redeems code──▶ engagement opened (one per company)
        │
        ├─▶ verifies domain via DNS TXT token  ── no invites until verified
        │
        └─▶ enters executive corporate addresses (must be on the verified domain)
                                  │
                SankofaEye e-mails a consent link to each address
                                  │
Executive ──opens link──▶ privacy notice ──▶ [I consent] or [No thanks]
                           (+ optional, unticked:          │
                            "share my tier with           nothing is checked;
                             the company")                 invite closed
                                  │
                       checks run (section 7)
            ┌─────────────────────┴──────────────────────────┐
   Executive: full detail                Company: aggregate counts only (≥ 3 completed,
   (fresh e-mailed link each visit)      non-opted-in), plus opted-in executives' tiers
```

Opening the consent link is not consent. Consent is the explicit button press on the notice
page. Sharing the individual tier is a **separate, unticked** choice on the same page, and can
be changed later.

---

## 5. Engagement codes

An engagement code is how [OPERATOR] turns the feature on for one company after a contract is
signed.

- **Hashed:**
  - The code is shown **once** when issued.
  - Only `HMAC-SHA256(server_pepper, code)` is stored. The pepper lives in the environment,
    not the database.
  - The UI shows only the last 4 characters, to tell codes apart.
- **Format:** 20 random characters from a URL-safe alphabet without look-alike characters
  (about 100 bits). Generated with `secrets`.
- **Expiring:**
  - An unredeemed code expires after 14 days.
  - A redeemed engagement expires after its contracted term (default 90 days). After that no
    new invites or checks can start, and retention ([section 10](#10-retention-and-deletion))
    takes over.
- **Revocable:**
  - Operator staff can revoke a code at any time. It stops working immediately.
  - Pending invites are cancelled.
  - Existing results follow the normal retention rules, and executives keep access to their
    own detail until deletion.
- **One per company:**
  - A company (organisation record) can hold **at most one active engagement**, enforced by a
    unique constraint on active engagements per organisation.
  - Re-issuing revokes the previous code.
- **Rate-limited:**
  - Redemption attempts are limited per account and per IP (for example 5 per hour, then a
    24-hour lock).
  - Every attempt is audit-logged. This reuses the existing rate-limit pattern in
    `routes/scan_guard.py`.
- **Caps:** each engagement has a maximum number of executives (default 15). Raising it is an
  operator action and is logged.

---

## 6. Domain verification (DNS TXT)

This proves the company controls the domain its executives' addresses are on, so nobody can
invite executives at someone else's company.

1. The admin starts verification. SankofaEye shows a record to publish:
   `_sankofaeye-verify.<domain>  TXT  "sankofaeye-verification=<random 32 chars>"`
2. The admin clicks **Check**. SankofaEye looks up that one TXT name. It makes no other
   request to the domain.
3. Verified when the value matches. The token is single-use and expires 7 days after it was
   created.
4. The domain is re-checked before **each new batch of invites**. If the record has been
   removed, invites are blocked until it is re-verified.
5. Subdomains of a verified domain are accepted. Other domains need their own verification.

Notes:
- The lookup uses the same preflight logic as scans (`utils/network_preflight.py`). On a
  network that blocks TXT lookups, verification shows a clear error instead of failing
  silently.
- The token is not a secret; it is published in public DNS. It only binds the domain to this
  engagement.

---

## 7. What is checked

There are three checks, all on **the one corporate address the executive consented to**, and
only after consent. Nothing else about the person is looked up.

| Check | Source | What it answers |
|---|---|---|
| Breach exposure | Have I Been Pwned: `breachedaccount/{email}` | Which known breaches included this address, when, and what kinds of data (for example "passwords, phone numbers") |
| Paste exposure | Have I Been Pwned: `pasteaccount/{email}` | Whether the address appeared in public pastes, with the paste date and site |
| Infostealer exposure | Hudson Rock Cavalier: search by e-mail | Whether a device holding this address's logins was infected by infostealer malware, and when |

**Kept from the results (data minimisation):**
- **Breach:** breach name, breach date, data classes, and whether passwords were included.
  The breach description text is not kept.
- **Paste:** source site, date, and paste count. The paste content and title are never
  fetched or kept.
- **Infostealer:**
  - Kept: the infection date, whether corporate-service logins were present (yes/no and a
    count), and the stealer family if returned.
  - **Never kept:** passwords, cookies, usernames for other services, the computer name, IP
    address, operating system, antivirus or file paths, even if the API returns them. Those
    fields are discarded on receipt, the same pattern as the existing ransomware.live and
    GitHub modules.

### Sensitive-category breaches

HIBP marks some breaches as sensitive (for example adult sites).

- **Nothing identifying is stored.** For any breach flagged `IsSensitive`, the name, site,
  date and data classes are discarded on receipt. Only a **count** is stored
  (`sensitive_breach_count`), plus whether any of them included passwords.
- **The executive sees an unnamed notice** on their own results page, for example:
  > *1 further breach from a sensitive-category site. Change any password you reused there.*

  The site is never named, not even to the executive, so the record cannot reveal it later.
  With 2 or more it reads "2 further breaches from sensitive-category sites".
- **Never shown to the company.** It is not in the aggregate, not in an opted-in individual
  tier, and it **does not affect the tier at all**. So the company cannot infer it from a
  tier change.
- It is also never shown to operator staff or written to the audit log.

**⚖ LEGAL REVIEW:**
- Confirm that keeping only a count, and telling the executive an unnamed sensitive breach
  exists, is proportionate.
- Confirm that excluding it from the tier is right.
- Confirm the wording of the notice.

**Re-checks:** a check runs once at consent. A re-check needs a new, explicit confirmation
from the executive. There is no automatic monitoring in this version.

---

## 8. What is never collected

These are never requested, stored, inferred or displayed, by design and by code review
checklist:
- **Home address**, or any postal address
- **Family members**, relationships or dependants
- **Phone numbers**, including any phone number returned inside breach or infostealer data
  (discarded on receipt)
- **Location**: GPS, IP geolocation, or travel
- **Social-media** profiles, posts, followers, or any scraping of social platforms
- Personal (non-corporate) e-mail addresses, even if the executive offers one
- Passwords, cookies or session tokens from any source
- Photos, ID documents, dates of birth, national ID numbers
- Names or details of sensitive-category breaches (count only; see [section 7](#7-what-is-checked))
- The executive's IP address or browser fingerprint on the consent page. Only the event is
  logged, never the network identity.

A test will assert that the exposure result schema has no field for any of the above, and
that third-party responses are reduced to the allowlisted fields before storage.

---

## 9. Who sees what

### Default: aggregate only

The company sees **group results**, never an individual's, unless that executive opts in.

| | Executive | Company admin | Operator staff |
|---|---|---|---|
| Invite progress | Own | **Counts only:** invited N, completed M, not completed N−M. No per-person status | Counts only |
| Consent decision | Own | **Not shown.** "Declined", "no response" and "expired" are all counted as "not completed" | Not shown |
| Breach / paste / infostealer detail | **Full detail (own)** | Never | Never |
| Sensitive-category breach notice | **Own, unnamed (count only)** | **Never** | Never |
| Tier: executives who did **not** opt in | Own | **Aggregate only**: count per tier, shown only when **at least 3** of these executives completed | Never |
| Tier: executives who **opted in** | Own | Listed individually: label (for example "Executive 3"), address and tier | Never |
| Recommendations | Personalised | Generic guidance per tier present | — |

**Aggregate rules** (for executives who did not opt in):
- The aggregate is computed **only over executives who completed and did not opt in**.
  Opted-in executives are shown individually and excluded from it, so revealing them doesn't
  narrow down the others.
- It is shown only when **at least 3** such executives completed. The engagement's minimum
  is configurable upwards, never below 3. Below that the company sees "Aggregate results
  appear once at least 3 executives have completed" and nothing else.
- Shown as counts per tier: "None 1 · Low 1 · Elevated 0 · High 1 (of 3 completed)".
- **Uniform-result guard:**
  - If every executive in the aggregate has the same tier, *and* every invited executive who
    did not opt in has completed, the counts would reveal each person's tier ("3 of 3
    High").
  - In that case the company sees only "At least one executive is Elevated or above" or "No
    executive is above Low", without counts.
  - **⚖ LEGAL REVIEW:** confirm this residual-inference guard is sufficient.
- The privacy notice tells the executive that group results are shared and that in a small
  group they may say something about the group as a whole.

**Individual opt-in:**
- This is a separate, **unticked** checkbox on the consent page. Consent to the check does
  not imply sharing.
- The executive can switch sharing on or off later from their own results page. Switching
  off removes their individual tier from the company view at once. They then count toward
  the aggregate again, subject to the rules above.
- An opted-in executive's sensitive-category notice is **never** shared, and never affects
  the shared tier.

**Risk tier definitions** (updated 2026-12-01 for Phase D3; the rules live in one function,
`utils/exec_exposure.assess_tier`):
- **High:** an infostealer infection in the last 24 months (or with an unknown date), or a
  breach that exposed passwords in the last 12 months.
- **Medium:** an older infostealer infection; a breach with passwords in the last 3 years; or
  any paste in the last 3 years.
- **Low:** anything else. That includes nothing found, only breaches older than 3 years, or
  breaches without passwords.
- **Not assessed:** no source could run, for example all disabled or the key rejected. It is
  never reported as Low. The executive counts as completed but is excluded from the group
  summary.

The tier uses only the sources that ran. When a source was not checked, the result is marked
partial and every view says so.

Sensitive-category breaches never count toward the tier. The company sees tier labels and
generic advice ("enable MFA, rotate passwords"), never which breach or when.

**⚖ LEGAL REVIEW:**
- Confirm that aggregate-by-default with an individual opt-in is proportionate in an
  employment context.
- Confirm the minimum group size of 3.
- Confirm the opt-in wording, and that an opt-in given on the employer's request is freely
  given.

**Executive access** (as built in Phase D3):
- The "Your results are ready" e-mail carries **one private link**. It is a random 32-byte
  token, stored only as a keyed hash, and it **expires when the engagement ends**.
- The trade-off against the earlier design (a fresh 15-minute link per visit) is that a
  forwarded link keeps working until the end. The page sets no-referrer, noindex and no-store
  headers, and withdraw is one click away.
- There are no passwords and no SankofaEye account.

**Group summary: published once, then frozen** (differencing protection, Phase D3):
- Before publishing, the company sees **counts only** (invited / checks finished / not
  completed) plus any opted-in individual levels.
- The summary is published **once**:
  - automatically when the engagement ends; or
  - earlier by an operator, with "Publish group summary". The button is enabled only when at
    least `aggregate_min` executives who are not sharing have finished.
- After that the numbers are **frozen**. Later completions or withdrawals don't change them;
  withdrawn people's data is still deleted, and the frozen counts hold no personal data.
- **Same-tier rule:** if everyone in it is at the same level, the published summary is hidden
  entirely. This is stricter than the earlier "coarse statement" idea.
- The publish event is audited.
- The company can view the frozen summary for `summary_view_days` (default 30) after the end.

---

## 10. Retention and deletion

| Data | Kept for | Then |
|---|---|---|
| Detailed results (including `sensitive_breach_count`) | **30 days** after the check | Deleted. The tier is kept |
| Risk tier and sharing choice | Until the engagement ends (max 90 days) | Deleted |
| Executive address | Encrypted, until the engagement ends | Deleted. Only the HMAC hash stays in the audit log |
| Consent record (notice version, time, decision, sharing choice and changes) | **⚖ LEGAL REVIEW:** proposed 2 years after the engagement ends, as evidence of consent | Deleted |
| Audit log | **⚖ LEGAL REVIEW:** proposed 2 years (existing `audit_retention_days` is 365) | Purged by the existing purge job pattern |
| Unredeemed codes, expired tokens | 30 days after expiry | Deleted |

**Retention job (Phase D3):** `exec_service.purge_expired()` runs **daily** from the
scheduler, and only when `exec_exposure_enabled`. Each run:
- publishes due group summaries;
- deletes detailed results 30 days after the check;
- deletes tiers, checks, addresses, names and tokens at engagement end or revocation;
- deletes expired withdraw tokens 30 days after expiry;
- writes a `purge_run` audit event with counts only.

**On request:**
- **Withdraw consent:** a link in **every** executive e-mail and on the consent and results
  pages. It deletes the executive's results and contact data **immediately** (Phase D3; this
  was "within 24 hours"). Any check that hasn't finished stores nothing. They leave the counts
  and any individual list at once; an already-published group summary stays frozen.
- **Stop sharing my tier:** immediate. The individual entry disappears from the company view.
- **Delete my data:** same as withdrawal, plus the encrypted address is removed immediately.
  The consent record keeps only the hash, decision and time, as evidence. **⚖ LEGAL REVIEW.**
- **Company leaves or engagement revoked:** company-side results are deleted at once.
  Executives keep access to their own detail until the 30-day deletion, and are told the
  engagement ended.

**Deletion is real:** rows are deleted, not flagged. Backups are rotated within the backup
retention window, which is documented.

**Third-party side:** HIBP and Hudson Rock receive the address for each lookup, so their own
retention applies. **⚖ LEGAL REVIEW:** obtain and record each provider's retention and
logging terms.

---

## 11. Audit logging

- **Append-only** `exec_exposure_audit` table, written for every event. It follows the
  existing `ScanAudit` pattern.
- **Events:**
  - code issued, redeemed (success or fail), revoked;
  - domain verification started, passed, failed;
  - invite sent or cancelled;
  - consent page viewed, consent given, consent declined, consent withdrawn;
  - **tier sharing turned on or off;**
  - check started or completed (per source: OK or failed, **no results**);
  - detail viewed by the executive; company view rendered (aggregate shown or suppressed,
    number of individual entries);
  - deletion requested and completed;
  - retention purge run.
- **Each row:** time (UTC), actor type and ID (operator, company user, or executive via
  invite ID), engagement ID, event, and outcome.
- **Never in the log:**
  - The executive's address: only `HMAC(pepper, lowercase email)`.
  - Results, tiers, breach names, the sensitive-breach count, or tokens.
  - IP addresses of executives. Company-admin IPs follow the existing scan-audit policy.
- **Visibility:**
  - Operator staff can read the log.
  - Company admins see their own engagement's events, as counts and labels only. The
    company's audit view does **not** show per-executive consent, decline or sharing
    events, because that would reveal individual decisions.

---

## 12. Ghana Data Protection Act, 2012 (Act 843)

This is a design-level view for the legal reviewer, not legal advice. Section references
are intentionally left for the reviewer to confirm.

| Topic | How the design addresses it | Review |
|---|---|---|
| **Registration with the Data Protection Commission** | [OPERATOR] registers (or updates its registration) as a data controller covering this purpose before launch, if required | **⚖ LEGAL REVIEW:** see [section 2](#2-who-operates-this-service) |
| **Lawful basis: consent** | Explicit, specific, informed consent from the data subject (the executive), given in their own mailbox, recorded with the notice version. Individual tier sharing is a separate opt-in | **⚖ LEGAL REVIEW:** confirm consent is valid given the employer–employee relationship |
| **Purpose specification** | One stated purpose: assess the executive's corporate-address exposure for account-security advice. No marketing, no profiling, no reuse | ✓ |
| **Further processing** | Results are never reused for other scans, benchmarking or training | ✓ |
| **Minimality** | One address, three checks, allowlisted fields only. Sensitive breaches reduced to a count. Company sees aggregates by default ([sections 7 to 9](#7-what-is-checked)) | ✓ |
| **Openness** | Plain-language notice before consent ([section 13](#13-privacy-notice-shown-on-the-consent-page)); full privacy policy linked | **⚖ LEGAL REVIEW:** notice wording |
| **Security safeguards** | Encryption, hashing, short retention, least-privilege views ([section 14](#14-data-protection-risks-and-mitigations)) | ✓ |
| **Data subject rights** (access, correction, objection, deletion) | Self-service view, sharing toggle, withdraw and delete; [PRIVACY CONTACT] for anything else | **⚖ LEGAL REVIEW:** response timelines |
| **Security compromise notification** | Incident procedure: notify the Commission and affected executives if exposure data is compromised | **⚖ LEGAL REVIEW:** confirm the notification duty and timing under Act 843 |
| **Cross-border transfer** | Each lookup sends the address to HIBP (Australia) and Hudson Rock (Israel) | **⚖ LEGAL REVIEW:** confirm Act 843 requirements for transfers outside Ghana, and whether the consent wording must name the countries (the draft notice does) |
| **Special categories** | None is sought. Sensitive-category breaches are reduced to an unnamed count, shown only to the executive | **⚖ LEGAL REVIEW:** see [section 7](#7-what-is-checked) |
| **Employment context** | Aggregate-only by default, minimum group of 3, uniform-result guard, individual sharing only by unticked opt-in; declines are indistinguishable from no response | **⚖ LEGAL REVIEW:** see [section 9](#9-who-sees-what) |

---

## 13. Privacy notice shown on the consent page

Shown before the consent buttons, in plain language, at a reading age a busy executive will
actually read. It is versioned: the version ID is stored with each consent.
**⚖ LEGAL REVIEW** of the final wording. The bracketed values come from
[section 2](#2-who-operates-this-service).

> **Your work e-mail and data breaches: your choice**
>
> **[Company name]** has asked **[OPERATOR]** to check whether your work e-mail address
> **[address]** appears in known data leaks. These leaks are a common way criminals break into
> work accounts. **We will only check if you say yes below.**
>
> **What we check:** only this one work address. We look it up in three places: data breach
> records and public pastes (via Have I Been Pwned, Australia), and infostealer malware
> records (via Hudson Rock, Israel). Each service receives your address to do the lookup.
>
> **What we never collect:** your home address, family, phone number, location, social
> media, personal e-mail, or any password.
>
> **Who sees what:**
> - **You** see your full results.
> - **[Company name]** sees only **group results**, such as how many executives are at each
>   risk level, and only once at least 3 have taken part. In a small group these may say
>   something about the group as a whole, but not your details.
> - [Company name] sees **your own** risk level (None, Low, Elevated or High) only if you
>   tick the box below. It never sees which breaches, dates or sites.
> - If your address appears in a breach from a **sensitive-category site**, only you are
>   told that one exists. We don't name the site, we don't keep its details, and your
>   company is never told.
> - If you say no, [Company name] isn't told. It only sees how many executives haven't
>   completed.
>
> **How long we keep it:** detailed results for 30 days, risk levels until the engagement
> ends (at most 90 days).
>
> **Your rights:** you can stop sharing, withdraw or delete at any time from your results
> page. We stop and delete your results within 24 hours. Ask us what we hold, or ask us to
> delete it, at **[PRIVACY CONTACT]**. You can also complain to the Data Protection
> Commission of Ghana.
>
> ☐ *Optional:* Also share my individual risk level with [Company name]. *(You can change
> this later.)*
>
> **[ Yes, check my work address ]  [ No thanks ]**
>
> *Operated by [OPERATOR], [OPERATOR ADDRESS]. Notice version [v1, date]. Full privacy
> policy: [link].*

---

## 14. Data-protection risks and mitigations

| # | Risk | Mitigation |
|---|---|---|
| 1 | **Pressured consent or pressured sharing:** the employer asks, so the executive feels unable to say no or to keep results private | Declines are indistinguishable from no response. Sharing is a separate unticked opt-in. The company sees no per-person status. There are no company reminders, only one optional system reminder after 3 days. **⚖ LEGAL REVIEW** |
| 2 | **Checking someone at another company:** an admin enters addresses on a domain they don't control | DNS TXT domain verification before any invite, re-checked before each batch. Addresses must be on the verified domain. The consent link goes to the mailbox itself, proving the executive controls it |
| 3 | **Forwarded or intercepted links:** someone else opens the consent or results page | Single-use, hashed, short-lived tokens (consent 7 days, results 15 minutes). Results always need a fresh link to the mailbox |
| 4 | **Individuals singled out from the aggregate** | Aggregate-only by default; minimum 3 completed; opted-in executives excluded from the aggregate; uniform-result guard (section 9); no per-person progress shown. **⚖ LEGAL REVIEW** |
| 5 | **Employer learns details from a shared tier** | Only four coarse tiers, no dates or breach names. Sharing is opt-in and can be revoked at any time |
| 6 | **Sensitive-category breach revealed** | The name, site and date are discarded on receipt; only a count is stored. Shown unnamed, to the executive only. Excluded from all tiers, logs and company views. **⚖ LEGAL REVIEW** |
| 7 | **Infostealer logs contain credentials, cookies or device details** | Allowlist on receipt: only date, yes/no, count and family are stored. Everything else is discarded unread and never logged. Tests assert this |
| 8 | **SankofaEye database breach** | Addresses encrypted at rest (key outside the database), lookups by HMAC hash. Detail kept 30 days only. No passwords stored. Least-privilege DB user |
| 9 | **Cross-border transfer** of the address to HIBP / Hudson Rock | Named in the notice with countries. One address, sent only after consent over TLS. Provider terms recorded. **⚖ LEGAL REVIEW** |
| 10 | **Third-party retention or logging** of looked-up addresses | Use providers' documented APIs only, and record their retention terms. Don't send anything beyond the address. **⚖ LEGAL REVIEW** |
| 11 | **Function creep:** results reused for marketing, benchmarking or other scans | Separate tables, no joins into scan or benchmark code. A purpose statement in code and contract. Code review checklist item |
| 12 | **Over-retention:** data outlives its purpose | Scheduled purge job with tests. Deletion means row deletion. Retention table published in the privacy policy |
| 13 | **Inaccurate or old results cause unfair judgement** | Tiers weight recent exposure. The executive sees the source and date of each item. The company view carries a "not a judgement of any individual" note |
| 14 | **Audit log becomes a personal-data store or reveals decisions** | Hashes only, no results or tiers, no executive IPs. The company's audit view omits per-executive consent and sharing events |
| 15 | **Engagement code leaked or guessed** | 100-bit random codes, hashed, expiring, revocable, rate-limited redemption, one active per company. All attempts audited |
| 16 | **Consent or sharing choice not provable later** | Consent record stores the notice version, decision, sharing choice and each change, with UTC times and the notice text archived by version |
| 17 | **Executive leaves the company** mid-engagement | Their corporate mailbox stops working, so they can't receive results links. Detail is deleted at 30 days as normal, and the company can cancel that executive's invite, which removes any shared tier. **⚖ LEGAL REVIEW:** whether to delete at once |
| 18 | **Operator identity unclear to the executive** | The notice names [OPERATOR], its address and [PRIVACY CONTACT] ([section 2](#2-who-operates-this-service)). No notice version can be published while those fields are still placeholders |

---

## 15. What each check sends to which third party

Every outbound call from this feature is listed here. Anything not listed is not sent.

| Step | Third party | Sent | Received and kept |
|---|---|---|---|
| Domain verification | The DNS resolver (system, or a public resolver if configured) | The TXT query name `_sankofaeye-verify.<domain>` | Whether the token matches |
| Consent invite e-mail | The configured SMTP provider (`SMTP_*` settings; a processor of [OPERATOR]) | Executive's corporate address, company name, consent link | Delivery status |
| Results link e-mail | The same SMTP provider | Executive's address, one-time link | Delivery status |
| Breach check | Have I Been Pwned (`haveibeenpwned.com` API, Australia) | The executive's address, [OPERATOR]'s API key, the User-Agent | Breach name, date, data classes, password yes/no. Sensitive breaches: count and password yes/no only |
| Paste check | Have I Been Pwned (paste API) | The executive's address, the API key | Paste source, date, count |
| Infostealer check | Hudson Rock Cavalier (Israel) | The executive's address | Infection count and dates only (Phase D3) |
| Breach check (added 2026-12-01) | XposedOrNot breach analytics (Google Cloud, region not stated) | The executive's address | Breach name, year, data categories. **⚖ Commercial use needs their licence; attribution required** |

**Never sent** for this feature: the executive's name, the company's other data, scan
results, or anything to Hunter.io, GitHub, SecurityTrails, Censys, search engines, social
media or any other source.

**Verified 2026-12-01 (Phase D3):**
- **Hudson Rock:**
  - The keyless endpoint is
    `cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email=`.
  - Each `stealers[]` entry carries `date_compromised`, `computer_name`, `operating_system`,
    `ip`, `malware_path`, `antiviruses`, `top_passwords` and `top_logins`.
  - **Only `date_compromised` is kept** (as an infection count and dates).
  - **⚖ Their ToS has no clause for the free tools.** Get written permission before
    production, or use the paid API. Until then the flag
    `exec_exposure.checks.hudsonrock_permission_confirmed: false` shows a "test use only"
    warning in admin and in `check_setup`.
- **HIBP v3:**
  - Endpoints: `breachedaccount` (sensitive and retired breaches are never returned by it)
    and `pasteaccount`.
  - Errors: 401/403 → "Not checked: HIBP key rejected"; 429 honours `retry-after`, default
    6 seconds.
  - Plans are now "Core 1–5 / Pro / High RPM".
  - **CC BY 4.0 attribution** is required on results shown to others; the results page
    credits HIBP.
  - Querying addresses not submitted by their owner, in order to contact or market to them,
    is prohibited. Consented checks for the executive's own security are not named
    explicitly: **⚖ legal review.**

**⚖ LEGAL REVIEW / verify before build:**
- HIBP's API terms and acceptable use for checking third parties' addresses with consent.
- Hudson Rock's terms and the current search-by-e-mail endpoint and fields.
- The SMTP provider's data-processing terms.
- Record each one in `docs/DATA_SOURCES.md` with a fetch date, as for the existing sources.

---

## 16. Database tables

All are new tables, separate from scan data. Names are indicative.

| Table | Key columns | Notes |
|---|---|---|
| `organisations` | id, name, created_at | If no organisation model exists yet. Links users to a company |
| `exec_engagement_codes` | id, org_id, code_hmac, code_last4, issued_by, issued_at, expires_at, redeemed_at, revoked_at, revoked_by | Unique on `code_hmac`. At most one active per `org_id` |
| `exec_engagements` | id, org_id, code_id, status (active/ended/revoked), max_executives, **aggregate_min** (default 3; check constraint ≥ 3), starts_at, ends_at | One active per `org_id` (partial unique index) |
| `exec_domain_verifications` | id, engagement_id, domain, txt_token, status, created_at, expires_at, verified_at, last_checked_at | The token is public by design |
| `exec_invites` | id, engagement_id, email_hmac, email_encrypted, display_label ("Executive 3"), invite_token_hmac, sent_at, expires_at, status (invited/completed/not_completed/cancelled) | `email_hmac` unique per engagement. Per-invite `status` is **never** exposed to the company; only counts |
| `exec_consents` | id, invite_id, notice_version, decision (consented/declined/withdrawn), decided_at, **share_tier_individually** (bool, default false) | No IP or user agent |
| `exec_sharing_changes` | id, invite_id, share_tier_individually, changed_at | History of opt-in / opt-out, as evidence. Never shown to the company |
| `exec_privacy_notices` | version, text, text_sha256, operator_name, privacy_contact, published_at | The archived wording behind each consent. Publishing is blocked while operator fields are placeholders |
| `exec_results` | id, invite_id, checked_at, detail_encrypted (allowlisted JSON, non-sensitive breaches only), **sensitive_breach_count** (int), **sensitive_password_exposed** (bool), tier, detail_delete_after, tier_delete_after | The sensitive fields are excluded from the tier and from every company or operator query |
| `exec_access_tokens` | id, invite_id, token_hmac, purpose (consent/results), expires_at, used_at | Single-use |
| `exec_exposure_audit` | id, ts, actor_type, actor_ref, engagement_id, invite_label, event, outcome | Append-only. No PII, no results or tiers |

**Company view:**
- Built by a single query function that returns either the aggregate (subject to
  `aggregate_min` and the uniform-result guard) or the opted-in individual entries.
- No route reads `exec_results` for the company any other way. Tests enforce this.

**Keys and secrets:**
- `EXEC_HMAC_PEPPER` and `EXEC_DATA_KEY` (the encryption key) live in the environment.
- They are reported by `scripts/check_setup.py` as set or not set only, as with the other keys.

---

## 17. Routes

New blueprint `routes/exec_exposure.py`.

**Operator staff** (existing admin, `ADMIN_EMAILS`):

| Method | Path | Purpose |
|---|---|---|
| GET | `/admin/exec/codes` | List codes (last 4, status) |
| POST | `/admin/exec/codes` | Issue a code for an organisation; show it once |
| POST | `/admin/exec/codes/<id>/revoke` | Revoke a code |
| GET | `/admin/exec/audit` | Audit log (no results) |

**Company admin** (logged in, belongs to the organisation):

| Method | Path | Purpose |
|---|---|---|
| POST | `/exec/redeem` | Redeem an engagement code (rate-limited) |
| GET | `/exec/engagement` | Domain status, **counts** (invited / completed / not completed), the **aggregate** (or the "appears once at least 3 have completed" message), and the **opted-in individual tiers**. No per-person status |
| POST | `/exec/engagement/domain` | Start domain verification; show the TXT record |
| POST | `/exec/engagement/domain/check` | Check the TXT record |
| POST | `/exec/engagement/invites` | Add executive addresses (verified domain only; within the cap) |
| GET | `/exec/engagement/invites` | The invited addresses and labels **without status**, so the admin can manage or cancel them |
| POST | `/exec/engagement/invites/<label>/cancel` | Cancel an invite (removes any shared tier) |

**Executive** (no account; token links from their mailbox):

| Method | Path | Purpose |
|---|---|---|
| GET | `/exec/consent/<token>` | Show the privacy notice, the unticked sharing checkbox and the buttons. Checks nothing |
| POST | `/exec/consent/<token>` | Consent (then queue checks) or decline. Records the sharing choice (default off) |
| POST | `/exec/me/link` | Request a fresh results link to the mailbox (form takes the address; the response is the same whether or not it exists) |
| GET | `/exec/me/<token>` | View own detail, the unnamed sensitive-category notice (if any), own tier and the current sharing choice (single-use, 15-minute token) |
| POST | `/exec/me/<token>/sharing` | Turn individual tier sharing on or off |
| POST | `/exec/me/<token>/withdraw` | Withdraw consent and delete results |
| POST | `/exec/me/<token>/delete` | Delete all data (as above, plus the address) |

**All routes:**
- CSRF protection on every POST.
- No token in logs (log the route pattern only).
- `Referrer-Policy: no-referrer` and `Cache-Control: no-store` on the executive pages.

---

## 18. Before building: decisions and open questions

1. Fill in [section 2](#2-who-operates-this-service): the operator entity, contacts and DPC
   registration. **⚖ LEGAL REVIEW**
2. Aggregate-only default, minimum group of 3, uniform-result guard, and opt-in wording
   ([section 9](#9-who-sees-what)). **⚖ LEGAL REVIEW**
3. Sensitive-category handling: count only, unnamed notice to the executive, excluded from
   the tier ([section 7](#7-what-is-checked)). **⚖ LEGAL REVIEW**
4. Consent-record and audit retention periods ([section 10](#10-retention-and-deletion)).
   **⚖ LEGAL REVIEW**
5. Act 843 cross-border transfer and breach-notification duties
   ([section 12](#12-ghana-data-protection-act-2012-act-843)). **⚖ LEGAL REVIEW**
6. HIBP (paid key) and Hudson Rock terms for consented third-party lookups
   ([section 15](#15-what-each-check-sends-to-which-third-party)). **⚖ LEGAL REVIEW**
7. Whether an `organisations` model already exists, or must be added first.
8. Choice of encryption library and key-rotation procedure for `EXEC_DATA_KEY`.

---

## 19. Legal review checklist

| # | Item | Section |
|---|---|---|
| L1 | Operator legal entity, contacts, controller / processor roles | 2 |
| L2 | Data Protection Commission registration for this purpose | 2, 12 |
| L3 | Validity of consent and of the sharing opt-in in the employer–employee context | 9, 12, 14 #1 |
| L4 | Aggregate-only default, minimum group of 3, uniform-result guard | 9, 14 #4 |
| L5 | Sensitive-category breaches: count only, unnamed notice to the executive, excluded from the tier | 7, 14 #6 |
| L6 | Cross-border transfer to Australia (HIBP) and Israel (Hudson Rock) | 12, 14 #9, 15 |
| L7 | Security-compromise notification duty and timing | 12 |
| L8 | Data-subject request response timelines | 12 |
| L9 | Retention of consent records, sharing history and audit logs | 10 |
| L10 | Deletion scope on withdrawal or departure (what evidence may be kept) | 10, 14 #17 |
| L11 | Final privacy-notice wording, including the sharing checkbox and the sensitive-category sentence | 13 |
| L12 | Third-party terms: HIBP, Hudson Rock, SMTP provider | 10, 15 |

---

## 20. Own-address e-mail check (revised 2026-12-01)

The **"Email check" tab** sits on the dashboard next to "Domain scan", with the account
e-mail pre-filled; there is also a nav link.

**Switch:** `email_check_enabled` (config, default false; env `EMAIL_CHECK_ENABLED`). It is
**independent** of `exec_exposure_enabled`. Routes are registered only when it is on, and
`check_setup.py` reports it.

**Addresses and proof:**
- **Any address the user can receive mail at**, work or personal.
- Ownership and consent are proven by a single-use link sent to that address, valid for
  24 hours. **Nothing goes to any source until its owner presses "Run the check".**
- The link page shows who asked, with the account e-mail masked (`s***o@g***.com`). It also
  offers **"I didn't request this"**, which cancels the link and checks nothing.

**Anti-spam:**
- At most **5 unused links per user**.
- At most **3 links to the same address per 24 hours**, across all requesters.

**Limits per plan** (`plans.*.email_checks_per_period` / `email_check_period_days`), counted
when a check **runs**:

| Plan | Checks |
|---|---|
| Free | 1 per 7 days |
| Basic | 3 per day |
| Professional | 10 per day |
| Enterprise | 25 per day |

Admins are unlimited.

**Same address once per 7 days** (all plans; XposedOrNot caches about 8 days): a repeat
request inside the window doesn't re-run. The link to the existing results is re-sent to
that address instead.

**Same machinery as the executive check:**
- The same `exec_sources.run_all` (Hudson Rock, XposedOrNot, and HIBP when enabled).
- The same minimisation, encryption, tier and "Not checked" rules.
- The same shared source budgets (`source_budgets.daily.xposedornot: 90`).

**Results and deletion:**
- Results are only behind the mailbox link, kept for 30 days, and deletable on the page.
- A daily `email_check_purge` job (only when the switch is on) removes unused links after
  24 hours and results after 30 days.

**Privacy notice:** its own short own-address notice at `/email-check/privacy`, with a
separate version constant `SELF_NOTICE_VERSION`. The version is recorded in the audit when a
check runs. **⚖ LEGAL REVIEW** of the wording.

**Audit:** user ids and per-source outcomes only, never addresses or results.
