"""twilio_enabled master switch: settings page, saved data, alert dispatch."""

import sys
import logging

import pytest

import alerts.alert_engine as ae
from utils.billing_flag import scan_owner


@pytest.fixture(autouse=True)
def _basic_plan(monkeypatch):
    # Users here edit alert settings, so they're on a plan with "alerts"
    # (plan gating itself: tests/test_plans.py).
    monkeypatch.setattr("utils.plans.plan_for", lambda user: "basic")

ADMIN = "admin@test.local"
TWILIO_HOST = "api.twilio.com"


class _Resp:
    status_code = 201
    text = "ok"


@pytest.fixture
def posted(monkeypatch):
    """Record every requests.post made by the alert engine (no network)."""
    calls = []
    monkeypatch.setattr(ae.requests, "post",
                        lambda url, *a, **k: calls.append(url) or _Resp())
    return calls


@pytest.fixture
def smtp_sent(monkeypatch):
    """Fake SMTP server for the real send_email_alert path."""
    sent = []

    class FakeSMTP:
        def __init__(self, host, port): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def ehlo(self): pass
        def starttls(self): pass
        def login(self, u, p): pass
        def sendmail(self, frm, to, msg): sent.extend(to)

    monkeypatch.setattr(ae.smtplib, "SMTP", FakeSMTP)
    for k, v in {"SMTP_HOST": "smtp.test", "SMTP_USER": "u", "SMTP_PASSWORD": "p"}.items():
        monkeypatch.setenv(k, v)
    return sent


@pytest.fixture
def twilio_creds(monkeypatch):
    for k, v in {"TWILIO_ACCOUNT_SID": "AC_test", "TWILIO_AUTH_TOKEN": "tok",
                 "TWILIO_FROM_PHONE": "+15550000000"}.items():
        monkeypatch.setenv(k, v)


# ── Settings page ─────────────────────────────────────────────────────────────

def test_alert_page_hides_whatsapp_sms_and_phone(make_user, client_for):
    html = client_for(make_user("alice@org.test")).get("/tracker/alerts").data.decode()
    assert 'name="alert_phone"' not in html
    assert 'value="whatsapp"' not in html and 'value="sms"' not in html
    assert 'value="email"' in html and 'value="webhook"' in html
    assert 'name="alert_email"' in html and 'name="webhook_url"' in html
    # "What triggers an alert" table is unchanged.
    assert "What Triggers an Alert" in html and "Phishing Alert" in html and "Score Change" in html


def test_alert_page_shows_twilio_fields_when_enabled(app, make_user, client_for, monkeypatch):
    monkeypatch.setitem(app.config, "TWILIO_ENABLED", True)
    html = client_for(make_user("alice@org.test")).get("/tracker/alerts").data.decode()
    assert 'name="alert_phone"' in html
    assert 'value="whatsapp"' in html and 'value="sms"' in html


def test_saving_settings_keeps_stored_whatsapp_sms_data(db, make_user, client_for, models):
    u = make_user("alice@org.test")
    u.alert_phone, u.alert_channels = "+233241234567", "email,whatsapp,sms"
    db.session.commit()

    r = client_for(u).post("/tracker/alerts", data={
        "alert_email": "soc@org.test", "channels": ["email", "webhook"],
        "webhook_url": "https://hooks.example/x"})
    assert r.status_code == 302
    db.session.expire_all()
    u = db.session.get(models.User, u.id)
    assert u.alert_phone == "+233241234567"                       # not wiped
    assert set(u.alert_channels.split(",")) == {"email", "webhook", "whatsapp", "sms"}
    assert u.alert_email == "soc@org.test" and u.alert_webhook == "https://hooks.example/x"


def test_tampered_form_cannot_add_twilio_channels_or_phone(db, make_user, client_for, models):
    u = make_user("bob@org.test")
    client_for(u).post("/tracker/alerts", data={
        "alert_email": "b@org.test", "channels": ["email", "whatsapp", "sms"],
        "alert_phone": "+233200000000"})
    db.session.expire_all()
    u = db.session.get(models.User, u.id)
    assert u.alert_channels == "email" and not u.alert_phone


# ── Dispatch ──────────────────────────────────────────────────────────────────

def test_dispatch_skips_whatsapp_sms_email_still_works(app, posted, smtp_sent, twilio_creds, caplog):
    caplog.set_level(logging.INFO)
    with scan_owner(ADMIN):                        # admins are skipped too
        results = ae.dispatch_alert("NEW_FINDING", "example.com", "detail", score=70,
                                    email="soc@org.test", phone="+233241234567",
                                    webhook_url="https://hooks.example/x")
    assert results.get("email") is True and smtp_sent == ["soc@org.test"]
    assert results.get("webhook") is True
    assert "whatsapp" not in results and "sms" not in results
    assert not any(TWILIO_HOST in url for url in posted)
    assert "twilio disabled (beta)" in caplog.text
    assert "twilio" not in sys.modules            # no Twilio client library loaded


def test_twilio_senders_are_noops_when_disabled(posted, twilio_creds):
    assert ae.send_whatsapp_alert("+233241234567", "NEW_FINDING", "example.com", "d") is False
    assert ae.send_sms_alert("+233241234567", "NEW_FINDING", "example.com", "d") is False
    assert posted == []


def test_dispatch_uses_twilio_when_enabled(app, posted, smtp_sent, twilio_creds, monkeypatch):
    monkeypatch.setenv("TWILIO_ENABLED", "true")
    with scan_owner(ADMIN):
        results = ae.dispatch_alert("NEW_FINDING", "example.com", "detail",
                                    email="soc@org.test", phone="+233241234567",
                                    channels=["email", "whatsapp", "sms"])
    assert results == {"email": True, "whatsapp": True, "sms": True}
    assert sum(TWILIO_HOST in url for url in posted) == 2
