import firebase_admin
from django.conf import settings
from django.test.signals import setting_changed

FIREBASE_CREDENTIALS_FILE = getattr(settings, "FIREBASE_CREDENTIALS_FILE", None)
FIREBASE_CREDENTIALS_DICT = getattr(settings, "FIREBASE_CREDENTIALS_DICT", None)

if not firebase_admin._apps:
    if FIREBASE_CREDENTIALS_FILE or FIREBASE_CREDENTIALS_DICT:
        cert = FIREBASE_CREDENTIALS_FILE or FIREBASE_CREDENTIALS_DICT
        firebase_admin.initialize_app(
            credential=firebase_admin.credentials.Certificate(cert=cert)
        )
    else:
        try:
            firebase_admin.initialize_app()
        except ValueError as e:
            raise ValueError(
                "Firebase credentials not found\n "
                "set FIREBASE_CREDENTIALS_FILE or FIREBASE_CREDENTIALS_DICT in django settings"
            ) from e


def reload_settings(*args, **kwargs):
    global FIREBASE_CREDENTIALS_FILE, FIREBASE_CREDENTIALS_DICT
    setting = kwargs.get("setting")
    if setting == "FIREBASE_CREDENTIALS_FILE":
        FIREBASE_CREDENTIALS_FILE = kwargs.get("value")
    elif setting == "FIREBASE_CREDENTIALS_DICT":
        FIREBASE_CREDENTIALS_DICT = kwargs.get("value")


setting_changed.connect(reload_settings)
