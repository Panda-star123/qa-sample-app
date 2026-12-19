"""Authentication: API keys, password + TOTP MFA, bearer tokens, replay and rate limiting."""

import base64
import json
import time

import pytest

from tests.api.conftest import ACME_ADMIN, ACME_VIEWER, GLOBEX_ADMIN, GLOBEX_VIEWER, totp

pytestmark = pytest.mark.security

PROTECTED_GETS = ["/api/auth/me", "/api/checks", "/api/accounts", "/api/scans"]


def login(client, persona):
    r = client.post("/api/auth/login", json={"email": persona.email, "password": persona.password})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["mfa_required"] is True
    return body["challenge_token"]


def mfa(client, challenge, code):
    return client.post("/api/auth/mfa", json={"challenge_token": challenge, "code": code})


def fresh_code(secret: str) -> str:
    """Avoid the last 2 s of a TOTP step so the code can't roll over mid-test."""
    if time.time() % 30 > 28:
        time.sleep(30 - time.time() % 30 + 0.2)
    return totp(secret)


def test_health_is_public(anon):
    assert anon.get("/api/health").json() == {"status": "ok"}


@pytest.mark.parametrize("path", PROTECTED_GETS)
def test_missing_credentials_401(anon, path):
    assert anon.get(path).status_code == 401


@pytest.mark.parametrize("path", PROTECTED_GETS)
def test_invalid_api_key_401(anon, path):
    assert anon.get(path, headers={"X-API-Key": "acme-admin-key-02"}).status_code == 401


@pytest.mark.parametrize(
    ("persona", "expected"),
    [
        (ACME_ADMIN, {"org_id": "org_acme", "org_name": "Org Acme", "role": "admin", "email": "alice@acme.example"}),
        (ACME_VIEWER, {"org_id": "org_acme", "org_name": "Org Acme", "role": "viewer", "email": "bob@acme.example"}),
        (
            GLOBEX_ADMIN,
            {"org_id": "org_globex", "org_name": "Org Globex", "role": "admin", "email": "carol@globex.example"},
        ),
        (
            GLOBEX_VIEWER,
            {"org_id": "org_globex", "org_name": "Org Globex", "role": "viewer", "email": "dan@globex.example"},
        ),
    ],
    ids=["acme-admin", "acme-viewer", "globex-admin", "globex-viewer"],
)
def test_me_with_api_key(anon, persona, expected):
    r = anon.get("/api/auth/me", headers={"X-API-Key": persona.api_key})
    assert r.status_code == 200
    assert r.json() == expected


@pytest.mark.parametrize(
    "body",
    [
        {"email": "alice@acme.example", "password": "wrong"},
        {"email": "nobody@acme.example", "password": "AcmeAdmin!2026"},
        {"email": "alice@acme.example", "password": "acmeadmin!2026"},
    ],
    ids=["bad-password", "unknown-user", "password-case"],
)
def test_login_bad_credentials_401(anon, body):
    assert anon.post("/api/auth/login", json=body).status_code == 401


def test_password_mfa_flow_returns_working_bearer(anon):
    challenge = login(anon, ACME_ADMIN)
    r = mfa(anon, challenge, fresh_code(ACME_ADMIN.totp_secret))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["token_type"] == "bearer"
    assert (body["org_id"], body["role"]) == ("org_acme", "admin")
    me = anon.get("/api/auth/me", headers={"Authorization": f"Bearer {body['access_token']}"})
    assert me.json()["email"] == "alice@acme.example"


@pytest.mark.parametrize("code", ["000000", "12345", "abcdef", ""], ids=["wrong", "short", "alpha", "empty"])
def test_bad_mfa_code_401(anon, code):
    challenge = login(anon, GLOBEX_ADMIN)
    if code == "000000" and totp(GLOBEX_ADMIN.totp_secret) == code:  # pragma: no cover - 1e-6 chance
        code = "000001"
    assert mfa(anon, challenge, code).status_code == 401
    # clear the failure counter so other tests are not rate limited
    assert mfa(anon, challenge, fresh_code(GLOBEX_ADMIN.totp_secret)).status_code == 200


def test_unknown_challenge_401(anon):
    assert mfa(anon, "mfa_doesnotexist", "123456").status_code == 401


def test_challenge_is_single_use(anon):
    challenge = login(anon, ACME_ADMIN)
    code = fresh_code(ACME_ADMIN.totp_secret)
    assert mfa(anon, challenge, code).status_code == 200
    assert mfa(anon, challenge, code).status_code == 401


@pytest.mark.xfail(strict=True, reason="BUG-07: a used TOTP code is accepted again on a new challenge")
def test_totp_code_replay_rejected(anon):
    code = fresh_code(ACME_VIEWER.totp_secret)
    assert mfa(anon, login(anon, ACME_VIEWER), code).status_code == 200
    assert mfa(anon, login(anon, ACME_VIEWER), code).status_code == 401


def test_mfa_rate_limited_after_repeated_failures(anon):
    """Uses dan@globex only, so the 60 s lockout cannot affect other tests."""
    challenge = login(anon, GLOBEX_VIEWER)
    # A previous run may still hold the 60 s lockout; a 429 probe does not add a failure, so wait it out.
    deadline = time.monotonic() + 75
    while (first := mfa(anon, challenge, "000000").status_code) == 429 and time.monotonic() < deadline:
        time.sleep(5)
    statuses = [first] + [mfa(anon, challenge, "000000").status_code for _ in range(4)]
    assert statuses == [401] * 5
    assert mfa(anon, challenge, "000000").status_code == 429
    # Even the correct code is refused while locked out.
    assert mfa(anon, challenge, totp(GLOBEX_VIEWER.totp_secret)).status_code == 429


def _bearer(anon, persona):
    r = mfa(anon, login(anon, persona), fresh_code(persona.totp_secret))
    assert r.status_code == 200
    return r.json()["access_token"]


def test_tampered_bearer_token_401(anon):
    token = _bearer(anon, GLOBEX_ADMIN)
    raw, sig = token.split(".", 1)
    payload = json.loads(base64.urlsafe_b64decode(raw))
    payload["org_id"] = "org_acme"
    forged = base64.urlsafe_b64encode(json.dumps(payload, separators=(",", ":")).encode()).decode()
    for bad in (f"{forged}.{sig}", f"{raw}.{'0' * len(sig)}", "garbage", raw):
        assert anon.get("/api/auth/me", headers={"Authorization": f"Bearer {bad}"}).status_code == 401


def test_invalid_api_key_is_not_rescued_by_bearer(anon):
    token = _bearer(anon, GLOBEX_ADMIN)
    r = anon.get("/api/auth/me", headers={"X-API-Key": "nope", "Authorization": f"Bearer {token}"})
    assert r.status_code == 401
