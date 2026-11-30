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

    return types.SimpleNamespace(
        Engagement=ExecEngagement, Member=ExecEngagementMember,
        DomainVerification=ExecDomainVerification, RedeemAttempt=ExecRedeemAttempt,
        Audit=ExecExposureAudit)
