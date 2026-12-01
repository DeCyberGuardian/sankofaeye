"""
Executive exposure check — database models (new tables only; no columns are
added to existing tables). See docs/EXEC_EXPOSURE_PLAN.md.

Phase D1: engagements (codes stored as keyed hashes only), the company account
link, domain verification, redemption attempts and the audit log.
"""

import types
from datetime import datetime


def define_models(db):
    class ExecEngagement(db.Model):
        __tablename__ = "exec_engagements"
        id              = db.Column(db.Integer, primary_key=True)
        company_name    = db.Column(db.String(200), nullable=False)
        primary_domain  = db.Column(db.String(255), nullable=False, index=True)
        max_executives  = db.Column(db.Integer, nullable=False)
        term_days       = db.Column(db.Integer, nullable=False)
        code_hmac       = db.Column(db.String(64), unique=True, nullable=False)
        code_last4      = db.Column(db.String(4), nullable=False)
        created_by      = db.Column(db.String(120), nullable=True)      # operator e-mail
        created_at      = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
        code_expires_at = db.Column(db.DateTime, nullable=False)        # 14 days unused
        ends_at         = db.Column(db.DateTime, nullable=False)        # term end
        redeemed_at     = db.Column(db.DateTime, nullable=True)
        revoked_at      = db.Column(db.DateTime, nullable=True)
        revoked_by      = db.Column(db.String(120), nullable=True)

    class ExecEngagementMember(db.Model):
        """Links the company account that redeemed the code to its engagement."""
        __tablename__ = "exec_engagement_members"
        id            = db.Column(db.Integer, primary_key=True)
        engagement_id = db.Column(db.Integer, db.ForeignKey("exec_engagements.id"),
                                  nullable=False, unique=True)
        user_id       = db.Column(db.Integer, db.ForeignKey("users.id"),
                                  nullable=False, index=True)
        joined_at     = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    class ExecDomainVerification(db.Model):
        __tablename__ = "exec_domain_verifications"
        id              = db.Column(db.Integer, primary_key=True)
        engagement_id   = db.Column(db.Integer, db.ForeignKey("exec_engagements.id"),
                                    nullable=False, index=True)
        domain          = db.Column(db.String(255), nullable=False)
        token           = db.Column(db.String(64), nullable=False)      # public by design
        created_at      = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
        expires_at      = db.Column(db.DateTime, nullable=False)
        verified_at     = db.Column(db.DateTime, nullable=True)
        last_checked_at = db.Column(db.DateTime, nullable=True)
        last_outcome    = db.Column(db.String(20), nullable=True)       # verified/mismatch/dns_error

    class ExecRedeemAttempt(db.Model):
        __tablename__ = "exec_redeem_attempts"
        id         = db.Column(db.Integer, primary_key=True)
        user_id    = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
        ip_hash    = db.Column(db.String(64), nullable=False, index=True)
        success    = db.Column(db.Boolean, nullable=False)
        created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)

    class ExecExposureAudit(db.Model):
        """Append-only. Never stores codes, tokens, e-mail addresses or results."""
        __tablename__ = "exec_exposure_audit"
        id            = db.Column(db.Integer, primary_key=True)
        created_at    = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)
        actor_type    = db.Column(db.String(16), nullable=False)    # operator/company/executive/system
        actor_ref     = db.Column(db.String(120), nullable=True)    # user id / operator e-mail
        engagement_id = db.Column(db.Integer, nullable=True, index=True)
        event         = db.Column(db.String(48), nullable=False)
        outcome       = db.Column(db.String(32), nullable=True)
        detail        = db.Column(db.String(300), nullable=True)    # fixed, non-personal text

    # ── Phase D2 (new tables only; the D1 tables above are unchanged) ──

    class ExecEngagementFlow(db.Model):
        """operator_managed (default) or self_service (D1 code + DNS)."""
        __tablename__ = "exec_engagement_flows"
        id                  = db.Column(db.Integer, primary_key=True)
        engagement_id       = db.Column(db.Integer, db.ForeignKey("exec_engagements.id"),
                                        nullable=False, unique=True)
        flow                = db.Column(db.String(20), nullable=False)
        verification_method = db.Column(db.String(20), nullable=True)  # contact_mailbox / dns_txt
        verified_at         = db.Column(db.DateTime, nullable=True)

    class ExecContact(db.Model):
        """The company contact for an operator-managed engagement (encrypted)."""
        __tablename__ = "exec_contacts"
        id                      = db.Column(db.Integer, primary_key=True)
        engagement_id           = db.Column(db.Integer, db.ForeignKey("exec_engagements.id"),
                                            nullable=False, unique=True)
        name_enc                = db.Column(db.Text, nullable=True)
        email_enc               = db.Column(db.Text, nullable=False)
        email_hmac              = db.Column(db.String(64), nullable=False)
        status_token_hmac       = db.Column(db.String(64), nullable=True, unique=True)
        status_token_expires_at = db.Column(db.DateTime, nullable=True)
        resent                  = db.Column(db.Boolean, nullable=False, default=False)
        created_at              = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    class ExecContactRequest(db.Model):
        """One authorisation request (a batch of addresses). Single-use, expiring."""
        __tablename__ = "exec_contact_requests"
        id             = db.Column(db.Integer, primary_key=True)
        engagement_id  = db.Column(db.Integer, db.ForeignKey("exec_engagements.id"),
                                   nullable=False, index=True)
        token_hmac     = db.Column(db.String(64), nullable=True, unique=True)
        created_at     = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
        expires_at     = db.Column(db.DateTime, nullable=True)
        sent_at        = db.Column(db.DateTime, nullable=True)
        send_error     = db.Column(db.String(120), nullable=True)
        used_at        = db.Column(db.DateTime, nullable=True)
        decision       = db.Column(db.String(12), nullable=True)      # confirmed / rejected
        notice_version = db.Column(db.String(32), nullable=True)
        ip_hash        = db.Column(db.String(64), nullable=True)

    class ExecInvite(db.Model):
        """
        pending_authorisation → queued → sending → sent → consented / declined
                                           └→ send_failed (admin retries)   cancelled
        Per-invite status is never shown to the company.
        """
        __tablename__ = "exec_invites"
        __table_args__ = (db.UniqueConstraint("engagement_id", "email_hmac"),)
        id                 = db.Column(db.Integer, primary_key=True)
        engagement_id      = db.Column(db.Integer, db.ForeignKey("exec_engagements.id"),
                                       nullable=False, index=True)
        contact_request_id = db.Column(db.Integer, db.ForeignKey("exec_contact_requests.id"),
                                       nullable=True)
        email_hmac         = db.Column(db.String(64), nullable=False)
        email_enc          = db.Column(db.Text, nullable=False)
        name_enc           = db.Column(db.Text, nullable=True)
        status             = db.Column(db.String(24), nullable=False, index=True)
        token_hmac         = db.Column(db.String(64), nullable=True, unique=True)
        token_expires_at   = db.Column(db.DateTime, nullable=True)
        sending_started_at = db.Column(db.DateTime, nullable=True)
        sent_at            = db.Column(db.DateTime, nullable=True)
        send_attempts      = db.Column(db.Integer, nullable=False, default=0)
        last_error         = db.Column(db.String(120), nullable=True)
        resent             = db.Column(db.Boolean, nullable=False, default=False)
        created_at         = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    class ExecConsent(db.Model):
        __tablename__ = "exec_consents"
        id             = db.Column(db.Integer, primary_key=True)
        invite_id      = db.Column(db.Integer, db.ForeignKey("exec_invites.id"),
                                   nullable=False, unique=True)
        decision       = db.Column(db.String(12), nullable=False)    # consented / declined
        share_tier     = db.Column(db.Boolean, nullable=False, default=False)
        notice_version = db.Column(db.String(32), nullable=False)
        ip_hash        = db.Column(db.String(64), nullable=True)
        decided_at     = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    class ExecEmailLog(db.Model):
        """Rate limiting + sending audit. Recipient as keyed hash only."""
        __tablename__ = "exec_email_log"
        id             = db.Column(db.Integer, primary_key=True)
        engagement_id  = db.Column(db.Integer, nullable=True, index=True)
        kind           = db.Column(db.String(16), nullable=False)   # contact / invite / admin_alert
        recipient_hmac = db.Column(db.String(64), nullable=True)
        status         = db.Column(db.String(8), nullable=False)    # sent / failed
        error          = db.Column(db.String(120), nullable=True)
        created_at     = db.Column(db.DateTime, default=datetime.utcnow, nullable=False, index=True)

    class ExecAdminAlert(db.Model):
        """Banner on /admin/engagements until acknowledged (e.g. contact said "This is wrong")."""
        __tablename__ = "exec_admin_alerts"
        id              = db.Column(db.Integer, primary_key=True)
        engagement_id   = db.Column(db.Integer, nullable=True)
        kind            = db.Column(db.String(32), nullable=False)
        message         = db.Column(db.String(300), nullable=False)
        created_at      = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
        acknowledged_at = db.Column(db.DateTime, nullable=True)
        acknowledged_by = db.Column(db.String(120), nullable=True)

    # ── Phase D3 ──────────────────────────────────────────────

    class ExecCheck(db.Model):
        """
        One check of one consenting executive's work address.
        queued → running → done | failed (admin retries; never auto-rerun).
        Results and tier are encrypted (EXEC_DATA_KEY); results are an allowlist only.
        """
        __tablename__ = "exec_checks"
        id                       = db.Column(db.Integer, primary_key=True)
        invite_id                = db.Column(db.Integer, db.ForeignKey("exec_invites.id"),
                                             nullable=False, unique=True)
        engagement_id            = db.Column(db.Integer, nullable=False, index=True)
        status                   = db.Column(db.String(12), nullable=False, index=True)
        queued_at                = db.Column(db.DateTime, nullable=False)
        started_at               = db.Column(db.DateTime, nullable=True)
        finished_at              = db.Column(db.DateTime, nullable=True)
        attempts                 = db.Column(db.Integer, nullable=False, default=0)
        last_error               = db.Column(db.String(240), nullable=True)   # redacted
        results_enc              = db.Column(db.Text, nullable=True)
        tier_enc                 = db.Column(db.Text, nullable=True)
        partial                  = db.Column(db.Boolean, nullable=False, default=False)
        detail_delete_after      = db.Column(db.DateTime, nullable=True)
        results_token_hmac       = db.Column(db.String(64), nullable=True, unique=True)
        results_token_expires_at = db.Column(db.DateTime, nullable=True)
        results_emailed_at       = db.Column(db.DateTime, nullable=True)
        results_email_error      = db.Column(db.String(120), nullable=True)

    class ExecWithdrawToken(db.Model):
        """Withdraw link in every executive e-mail (hash only; until the engagement ends)."""
        __tablename__ = "exec_withdraw_tokens"
        id         = db.Column(db.Integer, primary_key=True)
        invite_id  = db.Column(db.Integer, db.ForeignKey("exec_invites.id"),
                               nullable=False, index=True)
        token_hmac = db.Column(db.String(64), nullable=False, unique=True)
        expires_at = db.Column(db.DateTime, nullable=False)
        created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)

    class ExecGroupSummary(db.Model):
        """The company's group summary, published ONCE and then frozen (differencing
        protection). Counts only; no personal data."""
        __tablename__ = "exec_group_summaries"
        id             = db.Column(db.Integer, primary_key=True)
        engagement_id  = db.Column(db.Integer, nullable=False, unique=True)
        published_at   = db.Column(db.DateTime, nullable=False)
        trigger        = db.Column(db.String(16), nullable=False)   # admin / engagement_end
        published_by   = db.Column(db.String(120), nullable=True)   # admin e-mail (operator staff)
        state          = db.Column(db.String(12), nullable=False)   # shown / suppressed / too_few
        counts_json    = db.Column(db.Text, nullable=True)          # {"low": n, ...} when shown
        finished_count = db.Column(db.Integer, nullable=False, default=0)
        partial        = db.Column(db.Boolean, nullable=False, default=False)

    class SelfEmailCheck(db.Model):
        """A logged-in user's check of ONE of their own addresses (account e-mail or
        confirmed alert address). Nothing is looked up until the link sent to that
        mailbox is used (proves control + consent). Same sources and minimisation as the
        executive check; results encrypted; deleted after 30 days.
        pending → queued → running → done | failed"""
        __tablename__ = "user_email_checks"
        id           = db.Column(db.Integer, primary_key=True)
        user_id      = db.Column(db.Integer, nullable=False, index=True)
        email_hmac   = db.Column(db.String(64), nullable=False)
        email_enc    = db.Column(db.Text, nullable=False)
        status       = db.Column(db.String(12), nullable=False, index=True)
        token_hmac   = db.Column(db.String(64), nullable=False, unique=True)
        expires_at   = db.Column(db.DateTime, nullable=False)   # 24 h to confirm; 30 days after
        created_at   = db.Column(db.DateTime, nullable=False)
        confirmed_at = db.Column(db.DateTime, nullable=True)
        started_at   = db.Column(db.DateTime, nullable=True)
        finished_at  = db.Column(db.DateTime, nullable=True)
        attempts     = db.Column(db.Integer, nullable=False, default=0)
        last_error   = db.Column(db.String(240), nullable=True)   # redacted
        results_enc  = db.Column(db.Text, nullable=True)
        tier_enc     = db.Column(db.Text, nullable=True)
        partial      = db.Column(db.Boolean, nullable=False, default=False)

    return types.SimpleNamespace(
        SelfCheck=SelfEmailCheck,
        Engagement=ExecEngagement, Member=ExecEngagementMember,
        DomainVerification=ExecDomainVerification, RedeemAttempt=ExecRedeemAttempt,
        Audit=ExecExposureAudit,
        Flow=ExecEngagementFlow, Contact=ExecContact, ContactRequest=ExecContactRequest,
        Invite=ExecInvite, Consent=ExecConsent, EmailLog=ExecEmailLog,
        AdminAlert=ExecAdminAlert,
        Check=ExecCheck, WithdrawToken=ExecWithdrawToken, GroupSummary=ExecGroupSummary)
