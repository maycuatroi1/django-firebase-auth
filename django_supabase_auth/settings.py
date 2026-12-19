from django.conf import settings
from django.test.signals import setting_changed
from supabase import Client, create_client
from supabase.client import SupabaseException

SUPABASE_URL = getattr(settings, "SUPABASE_URL", None)
SUPABASE_KEY = getattr(settings, "SUPABASE_KEY", None)

try:
    supabase: Client = create_client(SUPABASE_URL, SUPABASE_KEY)
except SupabaseException as e:
    raise ValueError(
        "Supabase credentials not work\n "
        "set SUPABASE_URL or SUPABASE_KEY in django settings"
    ) from e


def reload_settings(*args, **kwargs):
    global SUPABASE_URL, SUPABASE_KEY
    setting = kwargs.get("setting")
    if setting == "SUPABASE_URL":
        SUPABASE_URL = kwargs.get("value")
    elif setting == "SUPABASE_KEY":
        SUPABASE_KEY = kwargs.get("value")


setting_changed.connect(reload_settings)
