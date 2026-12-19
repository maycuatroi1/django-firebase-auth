import sys
from pathlib import Path
from types import ModuleType, SimpleNamespace
from unittest.mock import MagicMock

import pytest
from django.contrib.auth import get_user_model
from rest_framework.parsers import JSONParser
from rest_framework.request import Request
from rest_framework.test import APIRequestFactory

from abstract_auth.abstract_auth import EmailNotVerified, InvalidAuthToken
from django_firebase_auth.models import UserFirebaseProfile

User = get_user_model()

pytestmark = pytest.mark.django_db


def _load_supabase_auth_class():
    fake_supabase = ModuleType("supabase")
    fake_supabase.Client = MagicMock()
    fake_supabase.create_client = MagicMock()
    fake_client_mod = ModuleType("supabase.client")

    class FakeSupabaseException(Exception):
        pass

    fake_client_mod.SupabaseException = FakeSupabaseException

    fake_settings = ModuleType("django_supabase_auth")
    fake_settings.__path__ = [
        str(Path(__file__).resolve().parent.parent / "django_supabase_auth")
    ]
    fake_settings.SUPABASE_URL = "https://example.supabase.co"
    fake_settings.SUPABASE_KEY = "test-key"

    fake_models = ModuleType("django_supabase_auth.models")
    fake_models.SupabaseAuthProfile = UserFirebaseProfile

    saved = {}
    injected = {
        "supabase": fake_supabase,
        "supabase.client": fake_client_mod,
        "django_supabase_auth": fake_settings,
        "django_supabase_auth.models": fake_models,
    }
    for name, mod in injected.items():
        saved[name] = sys.modules.get(name)
        sys.modules[name] = mod
    sys.modules.pop("django_supabase_auth.supabase_auth", None)

    try:
        import importlib

        mod = importlib.import_module("django_supabase_auth.supabase_auth")
        return mod.SupabaseAuth, fake_supabase.Client
    finally:
        sys.modules.pop("django_supabase_auth.supabase_auth", None)
        for name, prev in saved.items():
            if prev is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = prev


def test_supabase_rejects_unconfirmed_email_and_prevents_uid_rebind():
    SupabaseAuth, mock_client_cls = _load_supabase_auth_class()
    factory = APIRequestFactory()

    victim = User.objects.create_superuser(
        username="supa_victim",
        email="supa@example.com",
        password="pw",
    )

    unconfirmed_resp = SimpleNamespace(
        user=SimpleNamespace(
            id="attacker-supa-uid",
            email="supa@example.com",
            email_confirmed_at=None,
            user_metadata={"full_name": "Attacker"},
            phone=None,
        )
    )
    mock_client_cls.return_value.auth.get_user.return_value = unconfirmed_resp

    auth = SupabaseAuth()
    req = Request(
        factory.post("/login/", {"id_token": "tok"}, format="json"),
        parsers=[JSONParser()],
    )
    with pytest.raises(EmailNotVerified):
        auth.authenticate(req)
    assert not UserFirebaseProfile.objects.filter(user=victim).exists()

    confirmed_victim = SimpleNamespace(
        user=SimpleNamespace(
            id="victim-supa-uid",
            email="supa@example.com",
            email_confirmed_at="2026-01-01T00:00:00Z",
            user_metadata={"full_name": "Victim User"},
            phone=None,
        )
    )
    mock_client_cls.return_value.auth.get_user.return_value = confirmed_victim
    user, _ = auth.authenticate(req)
    assert user.pk == victim.pk
    assert UserFirebaseProfile.objects.get(user=victim).uid == "victim-supa-uid"

    confirmed_attacker = SimpleNamespace(
        user=SimpleNamespace(
            id="attacker-supa-uid",
            email="supa@example.com",
            email_confirmed_at="2026-01-01T00:00:00Z",
            user_metadata={"full_name": "Attacker"},
            phone=None,
        )
    )
    mock_client_cls.return_value.auth.get_user.return_value = confirmed_attacker
    with pytest.raises(InvalidAuthToken):
        auth.authenticate(req)
    assert UserFirebaseProfile.objects.get(user=victim).uid == "victim-supa-uid"
