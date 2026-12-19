from types import SimpleNamespace
from unittest.mock import patch

import firebase_admin.auth as firebase_auth_sdk
import pytest
from django.contrib.auth import get_user_model
from django.test import override_settings
from rest_framework.authtoken.models import Token
from rest_framework.parsers import JSONParser
from rest_framework.request import Request
from rest_framework.test import APIClient, APIRequestFactory

from abstract_auth.abstract_auth import (
    EmailNotVerified,
    InvalidAuthToken,
    TokenExpired,
)
from django_firebase_auth.firebase_auth import FirebaseAuthentication
from django_firebase_auth.managers import FirebaseUserManager
from django_firebase_auth.models import UserFirebaseProfile

User = get_user_model()

pytestmark = pytest.mark.django_db


def _make_drf_request(method="post", path="/login/", data=None, headers=None, host="testserver"):
    factory = APIRequestFactory()
    extra = {"HTTP_HOST": host}
    if headers:
        extra.update(headers)
    if method == "post":
        raw = factory.post(path, data if data is not None else {}, format="json", **extra)
    else:
        raw = factory.get(path, **extra)
    return Request(raw, parsers=[JSONParser()])


def test_unverified_email_cannot_take_over_existing_superuser():
    victim = User.objects.create_superuser(
        username="victim",
        email="victim@example.com",
        password="secret-password",
    )
    unverified_claims = {
        "uid": "attacker-firebase-uid",
        "email": "victim@example.com",
        "email_verified": False,
        "name": "Attacker",
    }

    client = APIClient()
    with patch(
        "firebase_admin.auth.verify_id_token", return_value=unverified_claims
    ):
        response = client.post(
            "/login/",
            {"firebase_auth_token": "valid-signed-unverified-token"},
            format="json",
        )

    assert response.status_code == 401
    assert not UserFirebaseProfile.objects.filter(user=victim).exists()
    assert not UserFirebaseProfile.objects.filter(uid="attacker-firebase-uid").exists()
    assert not Token.objects.filter(user=victim).exists()


@pytest.mark.parametrize("claim_value", [False, None, "", "true", "false", 1, 0])
def test_non_boolean_true_email_verified_rejected(claim_value):
    User.objects.create_user(
        username="victim",
        email="victim@example.com",
        password="secret-password",
    )
    claims = {
        "uid": "attacker-uid",
        "email": "victim@example.com",
    }
    if claim_value is not None:
        claims["email_verified"] = claim_value

    auth = FirebaseAuthentication()
    req = _make_drf_request(data={"firebase_auth_token": "tok"})

    with patch("firebase_admin.auth.verify_id_token", return_value=claims):
        with pytest.raises(EmailNotVerified) as exc_info:
            auth.authenticate(req)

    assert isinstance(exc_info.value, InvalidAuthToken)
    assert not UserFirebaseProfile.objects.exists()


def test_unverified_email_cannot_create_new_user():
    claims = {
        "uid": "new-attacker-uid",
        "email": "future-victim@example.com",
        "email_verified": False,
    }
    auth = FirebaseAuthentication()
    req = _make_drf_request(data={"firebase_auth_token": "tok"})

    with patch("firebase_admin.auth.verify_id_token", return_value=claims):
        with pytest.raises(EmailNotVerified):
            auth.authenticate(req)

    assert not User.objects.filter(email="future-victim@example.com").exists()


def test_existing_profile_uid_is_never_silently_rebound():
    victim = User.objects.create_superuser(
        username="victim",
        email="victim@example.com",
        password="secret-password",
    )
    profile = UserFirebaseProfile.objects.create(
        user=victim,
        uid="victim-firebase-uid",
    )
    different_uid_claims = {
        "uid": "attacker-firebase-uid",
        "email": "victim@example.com",
        "email_verified": True,
        "name": "Attacker",
    }

    auth = FirebaseAuthentication()
    req = _make_drf_request(data={"firebase_auth_token": "tok"})

    with patch("firebase_admin.auth.verify_id_token", return_value=different_uid_claims):
        with pytest.raises(InvalidAuthToken):
            auth.authenticate(req)

    profile.refresh_from_db()
    assert profile.uid == "victim-firebase-uid"


def test_direct_get_or_create_profile_refuses_uid_rebind():
    victim = User.objects.create_user(
        username="victim",
        email="victim@example.com",
        password="secret-password",
    )
    profile = UserFirebaseProfile.objects.create(
        user=victim,
        uid="victim-uid",
    )
    auth = FirebaseAuthentication()

    with pytest.raises(InvalidAuthToken):
        auth._get_or_create_profile(user=victim, uid="attacker-uid", avatar=None)

    profile.refresh_from_db()
    assert profile.uid == "victim-uid"


def test_lookup_uses_uid_before_email():
    user = User.objects.create_user(
        username="alice",
        email="old-alice@example.com",
        password="secret-password",
    )
    UserFirebaseProfile.objects.create(user=user, uid="alice-uid")
    claims = {
        "uid": "alice-uid",
        "email": "new-alice@example.com",
        "email_verified": True,
        "name": "Alice Smith",
        "picture": "https://example.com/alice.png",
        "phone_number": "+15550001111",
    }

    auth = FirebaseAuthentication()
    req = _make_drf_request(data={"firebase_auth_token": "tok"})

    with patch("firebase_admin.auth.verify_id_token", return_value=claims):
        authenticated_user, auth_obj = auth.authenticate(req)

    assert authenticated_user.pk == user.pk
    assert auth_obj is None
    assert User.objects.count() == 1
    user.refresh_from_db()
    assert user.first_name == "Alice"
    assert user.last_name == "Smith"
    profile = UserFirebaseProfile.objects.get(user=user)
    assert profile.uid == "alice-uid"
    assert profile.photo_url == "https://example.com/alice.png"
    assert profile.phone_number == "+15550001111"
    assert profile.display_name == "Alice Smith"


def test_verified_email_links_once_to_unlinked_existing_user_case_insensitive():
    existing = User.objects.create_user(
        username="bob",
        email="Bob@Example.com",
        password="secret-password",
    )
    claims = {
        "uid": "bob-uid",
        "email": "bob@example.com",
        "email_verified": True,
    }

    auth = FirebaseAuthentication()
    req = _make_drf_request(data={"firebase_auth_token": "tok"})

    with patch("firebase_admin.auth.verify_id_token", return_value=claims):
        authenticated_user, _ = auth.authenticate(req)

    assert authenticated_user.pk == existing.pk
    profile = UserFirebaseProfile.objects.get(user=existing)
    assert profile.uid == "bob-uid"


@override_settings(FIREBASE_AUTH_ALLOW_EMAIL_LINKING=False)
def test_email_linking_can_be_disabled_via_setting():
    User.objects.create_superuser(
        username="admin",
        email="admin@example.com",
        password="secret-password",
    )
    claims = {
        "uid": "admin-firebase-uid",
        "email": "admin@example.com",
        "email_verified": True,
    }
    auth = FirebaseAuthentication()
    req = _make_drf_request(data={"firebase_auth_token": "tok"})

    with patch("firebase_admin.auth.verify_id_token", return_value=claims):
        with pytest.raises(InvalidAuthToken):
            auth.authenticate(req)

    assert not UserFirebaseProfile.objects.exists()


@override_settings(FIREBASE_AUTH_ALLOW_EMAIL_LINKING=False)
def test_new_user_and_bound_user_still_work_when_email_linking_disabled():
    claims = {
        "uid": "fresh-uid",
        "email": "fresh@example.com",
        "email_verified": True,
        "name": "Fresh User",
    }
    auth = FirebaseAuthentication()
    req = _make_drf_request(data={"firebase_auth_token": "tok"})

    with patch("firebase_admin.auth.verify_id_token", return_value=claims):
        first_user, _ = auth.authenticate(req)
        second_user, _ = auth.authenticate(req)

    assert first_user.pk == second_user.pk
    assert not first_user.has_usable_password()


def test_ambiguous_email_fails_closed():
    User.objects.create_user(username="u1", email="dup@example.com", password="pw")
    User.objects.create_user(username="u2", email="dup@example.com", password="pw")
    claims = {
        "uid": "dup-uid",
        "email": "dup@example.com",
        "email_verified": True,
    }
    auth = FirebaseAuthentication()
    req = _make_drf_request(data={"firebase_auth_token": "tok"})

    with patch("firebase_admin.auth.verify_id_token", return_value=claims):
        with pytest.raises(InvalidAuthToken):
            auth.authenticate(req)


def test_duplicate_uid_profiles_fail_closed():
    u1 = User.objects.create_user(username="u1", email="u1@example.com", password="pw")
    u2 = User.objects.create_user(username="u2", email="u2@example.com", password="pw")
    UserFirebaseProfile.objects.create(user=u1, uid="shared-uid")
    UserFirebaseProfile.objects.create(user=u2, uid="shared-uid")
    claims = {
        "uid": "shared-uid",
        "email": "u1@example.com",
        "email_verified": True,
    }
    auth = FirebaseAuthentication()
    req = _make_drf_request(data={"firebase_auth_token": "tok"})

    with patch("firebase_admin.auth.verify_id_token", return_value=claims):
        with pytest.raises(InvalidAuthToken):
            auth.authenticate(req)


@override_settings(DEBUG=True)
def test_localhost_debug_username_bypass_is_removed():
    User.objects.create_superuser(
        username="admin",
        email="admin@example.com",
        password="secret-password",
    )
    auth = FirebaseAuthentication()
    req = _make_drf_request(
        method="get",
        headers={"HTTP_AUTHORIZATION": "admin"},
        host="localhost:8000",
    )

    with patch(
        "firebase_admin.auth.verify_id_token",
        side_effect=firebase_auth_sdk.InvalidIdTokenError("bad token"),
    ):
        with pytest.raises(InvalidAuthToken):
            auth.authenticate(req)


def test_firebase_verification_errors_map_to_401():
    auth = FirebaseAuthentication()
    req = _make_drf_request(data={"firebase_auth_token": "bad-token"})

    with patch(
        "firebase_admin.auth.verify_id_token",
        side_effect=firebase_auth_sdk.InvalidIdTokenError("invalid"),
    ):
        with pytest.raises(InvalidAuthToken):
            auth.authenticate(req)

    with patch(
        "firebase_admin.auth.verify_id_token",
        side_effect=firebase_auth_sdk.ExpiredIdTokenError("expired", cause=None),
    ):
        with pytest.raises(TokenExpired) as exc_info:
            auth.authenticate(req)
        assert isinstance(exc_info.value, InvalidAuthToken)

    with patch(
        "firebase_admin.auth.verify_id_token",
        side_effect=firebase_auth_sdk.RevokedIdTokenError("revoked"),
    ):
        with pytest.raises(InvalidAuthToken):
            auth.authenticate(req)

    with patch(
        "firebase_admin.auth.verify_id_token",
        side_effect=firebase_auth_sdk.UserDisabledError("disabled"),
    ):
        with pytest.raises(InvalidAuthToken):
            auth.authenticate(req)

    with patch(
        "firebase_admin.auth.verify_id_token",
        side_effect=ValueError("malformed"),
    ):
        with pytest.raises(InvalidAuthToken):
            auth.authenticate(req)


def test_inactive_user_rejected():
    user = User.objects.create_user(
        username="banned",
        email="banned@example.com",
        password="pw",
        is_active=False,
    )
    UserFirebaseProfile.objects.create(user=user, uid="banned-uid")
    claims = {
        "uid": "banned-uid",
        "email": "banned@example.com",
        "email_verified": True,
    }
    auth = FirebaseAuthentication()
    req = _make_drf_request(data={"firebase_auth_token": "tok"})

    with patch("firebase_admin.auth.verify_id_token", return_value=claims):
        with pytest.raises(InvalidAuthToken):
            auth.authenticate(req)


def test_missing_name_claim_authenticates_cleanly():
    claims = {
        "uid": "noname-uid",
        "email": "noname@example.com",
        "email_verified": True,
    }
    auth = FirebaseAuthentication()
    req = _make_drf_request(data={"firebase_auth_token": "tok"})

    with patch("firebase_admin.auth.verify_id_token", return_value=claims):
        user, _ = auth.authenticate(req)

    assert user.email == "noname@example.com"
    assert user.first_name == ""
    assert user.last_name == ""
    assert UserFirebaseProfile.objects.get(user=user).uid == "noname-uid"


def test_missing_name_does_not_wipe_existing_user_name():
    user = User.objects.create_user(
        username="carol",
        email="carol@example.com",
        password="pw",
        first_name="Carol",
        last_name="Danvers",
    )
    UserFirebaseProfile.objects.create(user=user, uid="carol-uid")
    claims = {
        "uid": "carol-uid",
        "email": "carol@example.com",
        "email_verified": True,
        "name": None,
    }
    auth = FirebaseAuthentication()
    req = _make_drf_request(data={"firebase_auth_token": "tok"})

    with patch("firebase_admin.auth.verify_id_token", return_value=claims):
        auth.authenticate(req)

    user.refresh_from_db()
    assert user.first_name == "Carol"
    assert user.last_name == "Danvers"


def test_authorization_header_schemes_and_empty_requests():
    auth = FirebaseAuthentication()

    assert auth.authenticate(_make_drf_request(method="get")) is None

    token_req = _make_drf_request(
        method="get", headers={"HTTP_AUTHORIZATION": "Token drf-token-123"}
    )
    assert auth.authenticate(token_req) is None

    basic_req = _make_drf_request(
        method="get", headers={"HTTP_AUTHORIZATION": "Basic dXNlcjpwYXNz"}
    )
    assert auth.authenticate(basic_req) is None

    empty_bearer = _make_drf_request(
        method="get", headers={"HTTP_AUTHORIZATION": "Bearer   "}
    )
    with pytest.raises(InvalidAuthToken):
        auth.authenticate(empty_bearer)

    bearer_req = _make_drf_request(
        method="get", headers={"HTTP_AUTHORIZATION": "Bearer good-token"}
    )
    claims = {
        "uid": "bearer-uid",
        "email": "bearer@example.com",
        "email_verified": True,
    }
    with patch("firebase_admin.auth.verify_id_token", return_value=claims) as mock_verify:
        user, _ = auth.authenticate(bearer_req)

    mock_verify.assert_called_once_with(
        "good-token", check_revoked=True, clock_skew_seconds=5
    )
    assert user.email == "bearer@example.com"


def test_login_endpoint_end_to_end():
    client = APIClient()
    claims = {
        "uid": "e2e-uid",
        "email": "e2e@example.com",
        "email_verified": True,
        "name": "John Ronald Reuel Tolkien",
    }

    with patch("firebase_admin.auth.verify_id_token", return_value=claims):
        ok = client.post(
            "/login/",
            {"firebase_auth_token": "verified-token"},
            format="json",
        )

    assert ok.status_code == 200
    assert "token" in ok.data
    user = User.objects.get(email="e2e@example.com")
    assert user.first_name == "John"
    assert user.last_name == "Ronald Reuel Tolkien"

    empty = client.post("/login/", {"firebase_auth_token": ""}, format="json")
    assert empty.status_code == 400


def test_firebase_user_manager_handles_optional_fields():
    manager = FirebaseUserManager()
    created = SimpleNamespace(uid="mgr-uid")
    with patch("django_firebase_auth.managers.auth.create_user", return_value=created) as mock_create:
        res = manager._service_create_user(email="m@example.com", password="pw")

    assert res.uid == "mgr-uid"
    mock_create.assert_called_once_with(
        email="m@example.com",
        email_verified=False,
        password="pw",
        disabled=False,
    )


def test_raw_token_header_and_non_mapping_json_body():
    auth = FirebaseAuthentication()
    claims = {
        "uid": "raw-uid",
        "email": "raw@example.com",
        "email_verified": True,
    }
    raw_req = _make_drf_request(
        method="get", headers={"HTTP_AUTHORIZATION": "raw-jwt-token"}
    )
    with patch("firebase_admin.auth.verify_id_token", return_value=claims):
        user, _ = auth.authenticate(raw_req)
    assert user.email == "raw@example.com"

    list_req = _make_drf_request(method="post", data=[1, 2, 3])
    assert auth.authenticate(list_req) is None


@pytest.mark.parametrize(
    "bad_claims",
    [
        {"email": "nouid@example.com", "email_verified": True},
        {"uid": "   ", "email": "nouid@example.com", "email_verified": True},
        {"uid": "noemail-uid", "email_verified": True},
        {"uid": "bademail-uid", "email": "not-an-email", "email_verified": True},
    ],
)
def test_missing_uid_or_email_rejected(bad_claims):
    auth = FirebaseAuthentication()
    req = _make_drf_request(data={"firebase_auth_token": "tok"})
    with patch("firebase_admin.auth.verify_id_token", return_value=bad_claims):
        with pytest.raises(InvalidAuthToken):
            auth.authenticate(req)


@override_settings(FIREBASE_CREDENTIALS_FILE="/tmp/nonexistent.json")
def test_override_settings_does_not_recurse():
    from django_firebase_auth import settings as dfa_settings

    assert dfa_settings.FIREBASE_CREDENTIALS_FILE == "/tmp/nonexistent.json"
