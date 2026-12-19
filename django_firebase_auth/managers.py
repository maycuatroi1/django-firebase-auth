from firebase_admin import auth

from abstract_auth.abstract_user_manager import AbstractUserManager


class FirebaseUserManager(AbstractUserManager):
    def _service_create_user(
        self, email, password, phone_number=None, display_name=None
    ):
        kwargs = {
            "email": email,
            "email_verified": False,
            "password": password,
            "disabled": False,
        }
        if phone_number:
            kwargs["phone_number"] = str(phone_number)
        if display_name:
            kwargs["display_name"] = display_name
        return auth.create_user(**kwargs)
