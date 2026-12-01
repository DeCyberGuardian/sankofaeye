"""
"Email me the PDF" through the REAL path: the rendered results page's own form
(action + CSRF field), the real exec_mailer.send() and smtplib's real message
flattening — only the network socket is faked.

    venv/bin/python -m pytest tests/test_pdf_email_real_path.py
"""

import re
import smtplib
from email import message_from_bytes
from email import policy as email_policy
from unittest import mock

import pytest

import exec_service as svc
from utils import exec_mailer
from tests.test_exec_invitations import (m, outbox, _enterprise_plan, _csrf, text,  # noqa: F401
                                         EXECS)
from tests.test_exec_checks import (cfg, sources, HR_INFECTED, XON_FOUND,  # noqa: F401
                                    _setup_confirmed, _invite_tokens, _decide, _results_link)
from tests.test_self_check import (_plans_from_defaults, _request, _link, _post,  # noqa: F401
                                   USER, OTHER)


class FakeSMTP(smtplib.SMTP):
    """Real smtplib.SMTP logic (send_message → flatten → sendmail) without a socket."""
    sent = []

    def __init__(self, host="", port=0, *a, **k):
        self.host, self.port = host, port
        self.esmtp_features = {"starttls": "", "auth": "LOGIN PLAIN", "size": "35882577"}
        self.does_esmtp = True
        self.ehlo_resp = b"fake"
        self._host = host
        self.local_hostname = "test"
        self.sock = None
        self.file = None

    def ehlo_or_helo_if_needed(self):
        return None

    def starttls(self, *a, **k):
        return (220, b"ok")

    def login(self, user, password, *a, **k):
        return (235, b"ok")

    def sendmail(self, from_addr, to_addrs, msg, mail_options=(), rcpt_options=()):
        FakeSMTP.sent.append({"from": from_addr, "to": list(to_addrs), "data": msg})
        return {}

    def quit(self):
        return (221, b"bye")

    def close(self):
        return None


@pytest.fixture
def real_smtp(monkeypatch):
    """Context manager: the real exec_mailer.send with a socket-less SMTP class."""
    monkeypatch.setenv("SMTP_PORT", "587")
    monkeypatch.setenv("SMTP_USER", "mailer@test.invalid")
    monkeypatch.setenv("SMTP_PASSWORD", "app-password-123")
    FakeSMTP.sent = []

    class _Ctx:
        sent = FakeSMTP.sent

        def __enter__(self):
            self._p1 = mock.patch.object(exec_mailer.smtplib, "SMTP", FakeSMTP)
            self._p2 = mock.patch.object(exec_mailer, "send", _REAL_SEND)
            self._p1.start()
            self._p2.start()
            return FakeSMTP.sent

        def __exit__(self, *exc):
            self._p2.stop()
            self._p1.stop()
    return _Ctx()


_REAL_SEND = exec_mailer.send       # captured at import, before any test patches it


def _form(html, action_part):
    """(action, fields) of the rendered form whose action contains `action_part`."""
    for mt in re.finditer(r'<form([^>]*)>(.*?)</form>', html, re.S):
        act = re.search(r'action="([^"]*)"', mt.group(1))
        action = act.group(1) if act else ""
        if (action_part and action_part in action) or (not action_part and not act):
            fields = dict(re.findall(r'<input type="hidden" name="([^"]+)" value="([^"]*)"',
                                     mt.group(2)))
            return action, fields
    raise AssertionError(f"no form posting to *{action_part}* in page")


def _assert_pdf_mail(sent, to):
    assert sent, "nothing reached smtplib.sendmail"
    rec = sent[-1]
    assert rec["to"] == [to]
    msg = message_from_bytes(rec["data"] if isinstance(rec["data"], bytes)
                             else rec["data"].encode(), policy=email_policy.default)
    assert msg["Subject"] == svc.PDF_SUBJECT
    atts = list(msg.iter_attachments())
    assert len(atts) == 1 and atts[0].get_content_type() == "application/pdf"
    assert atts[0].get_content().startswith(b"%PDF")
    assert to not in atts[0].get_filename()


def test_email_check_page_form_sends_pdf_via_real_smtp_path(m, outbox, make_user, client_for,
                                                           cfg, sources, real_smtp):
    sources["hr"][OTHER] = HR_INFECTED
    sources["xon"][OTHER] = XON_FOUND
    _request(client_for(make_user(USER)), OTHER)
    tok = _link(outbox, OTHER)
    owner = client_for(None)                         # the mailbox owner's browser
    page = owner.get(f"/email-check/c/{tok}").get_data(as_text=True)
    action, fields = _form(page, "")                  # the Run form posts to the page itself
    owner.post(f"/email-check/c/{tok}", data={**fields, "action": "run"})
    page = owner.get(f"/email-check/c/{tok}").get_data(as_text=True)
    assert "Email me the PDF" in page
    action, fields = _form(page, "/email-pdf")
    with real_smtp as sent:
        r = owner.post(action, data=fields)
    out = r.get_data(as_text=True)
    assert r.status_code == 200 and "e-mailed the PDF" in out, out[-600:]
    _assert_pdf_mail(sent, OTHER)


def test_executive_results_page_form_sends_pdf_via_real_smtp_path(m, outbox, make_user,
                                                                 client_for, cfg, sources,
                                                                 real_smtp):
    sources["hr"][EXECS[0]] = HR_INFECTED
    _setup_confirmed(m, outbox, make_user, client_for)
    _decide(client_for, _invite_tokens(outbox)[EXECS[0]], "yes")
    tok = _results_link(outbox, EXECS[0])
    exec_browser = client_for(None)
    page = exec_browser.get(f"/exec/r/{tok}").get_data(as_text=True)
    action, fields = _form(page, "/email-pdf")
    with real_smtp as sent:
        r = exec_browser.post(action, data=fields)
    out = r.get_data(as_text=True)
    assert r.status_code == 200 and "e-mailed the PDF" in out, out[-600:]
    _assert_pdf_mail(sent, EXECS[0])
