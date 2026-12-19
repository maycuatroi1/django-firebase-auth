"""Base DRF authentication backed by external identity providers."""

import abc
from collections.abc import Mapping

from django.conf import settings
from django.contrib.auth import get_user_model
from django.db import transaction
from django.utils import timezone
from rest_framework import authentication, status
from rest_framework.exceptions import APIException


class NoAuthToken(APIException):
    status_code = status.HTTP_401_UNAUTHORIZED
    default_detail = "No authentication token provided"
    default_code = "no_auth_token"


class InvalidAuthToken(APIException):
    status_code = status.HTTP_401_UNAUTHORIZED
    default_detail = "Invalid authentication token provided"
    default_code = "invalid_token"


class TokenExpired(InvalidAuthToken):
    status_code = status.HTTP_401_UNAUTHORIZED
    default_detail = "Authorization token is expired"
    default_code = "token_expired"


class EmailNotVerified(InvalidAuthToken):
    status_code = status.HTTP_401_UNAUTHORIZED
    default_detail = "Email address is not verified"
    default_code = "email_not_verified"


class FirebaseError(APIException):
    status_code = status.HTTP_500_INTERNAL_SERVER_ERROR
    default_detail = (
        "The user provided with the auth token is not a "
        "valid Firebase user, it has no Firebase UID"
    )
    default_code = "no_firebase_uid"


def djb2(seed):
    hash_value = 5381
    for char in seed:
        hash_value = ((hash_value << 5) + hash_value) + ord(char)
    return hex(hash_value & 0xFFFFFFFF)[2:]


class AbstractAuthentication(authentication.BaseAuthentication):
    token_post_index_name = "id_token"
    profile_model = None
    allow_email_linking_setting = "FIREBASE_AUTH_ALLOW_EMAIL_LINKING"

    def _extract_token(self, request):
        data = getattr(request, "data", None)
        if isinstance(data, Mapping) and self.token_post_index_name in data:
            body_token = data.get(self.token_post_index_name)
            if body_token is not None and body_token != "":
                if not isinstance(body_token, str):
                    raise InvalidAuthToken()
                stripped = body_token.strip()
                if stripped:
                    return stripped

        auth_header = (request.META.get("HTTP_AUTHORIZATION") or "").strip()
        if not auth_header:
            return None

        parts = auth_header.split()
        scheme = parts[0].lower()
        if scheme == "bearer":
            if len(parts) != 2:
                raise InvalidAuthToken()
            return parts[1]
        if len(parts) == 1 and scheme not in {"basic", "token", "digest", "negotiate"}:
            return parts[0]
        return None

    def _allow_email_linking(self):
        return bool(getattr(settings, self.allow_email_linking_setting, True))

    def _get_profile_by_uid(self, uid):
        if self.profile_model is None:
            return None
        profiles = list(
            self.profile_model.objects.select_related("user").filter(uid=uid)[:2]
        )
        if len(profiles) > 1:
            raise InvalidAuthToken("Multiple profiles are linked to this UID")
        return profiles[0] if profiles else None

    def _get_profile_by_user(self, user):
        if self.profile_model is None:
            return None
        return self.profile_model.objects.filter(user=user).first()

    def _build_username(self, user_model, email, uid):
        local_part = email.split("@")[0]
        username_field = getattr(user_model, "USERNAME_FIELD", "username")
        max_length = user_model._meta.get_field(username_field).max_length or 150
        suffix = f"#{djb2(email)}"
        candidate = f"{local_part[: max(0, max_length - len(suffix))]}{suffix}"
        if not user_model.objects.filter(**{username_field: candidate}).exists():
            return candidate
        uid_suffix = f"#{djb2(uid)}"
        return f"{local_part[: max(0, max_length - len(uid_suffix))]}{uid_suffix}"

    def _create_user(self, user_model, email, uid, first_name, last_name):
        field_names = {f.name for f in user_model._meta.concrete_fields}
        email_field = getattr(user_model, "EMAIL_FIELD", "email")
        username_field = getattr(user_model, "USERNAME_FIELD", "username")

        create_kwargs = {}
        if email_field in field_names:
            create_kwargs[email_field] = email
        if username_field in field_names and username_field != email_field:
            create_kwargs[username_field] = self._build_username(user_model, email, uid)
        if first_name and "first_name" in field_names:
            max_len = user_model._meta.get_field("first_name").max_length or 150
            create_kwargs["first_name"] = first_name[:max_len]
        if last_name and "last_name" in field_names:
            max_len = user_model._meta.get_field("last_name").max_length or 150
            create_kwargs["last_name"] = last_name[:max_len]

        user = user_model(**create_kwargs)
        user.set_unusable_password()
        user.save()
        return user

    def _resolve_user_and_profile(self, uid, email, avatar_url, first_name, last_name):
        user_model = get_user_model()
        email_field = getattr(user_model, "EMAIL_FIELD", "email")

        with transaction.atomic():
            profile = self._get_profile_by_uid(uid)
            if profile is not None:
                user = profile.user
                if not user.is_active:
                    raise InvalidAuthToken("User account is disabled")
                return user, profile

            matches = list(
                user_model.objects.filter(**{f"{email_field}__iexact": email})[:2]
            )
            if len(matches) > 1:
                raise InvalidAuthToken("Multiple accounts match this email address")

            if matches:
                user = matches[0]
                existing_profile = self._get_profile_by_user(user)
                if (
                    existing_profile is not None
                    and existing_profile.uid
                    and existing_profile.uid != uid
                ):
                    raise InvalidAuthToken(
                        "Account is already linked to a different UID"
                    )
                if not self._allow_email_linking():
                    raise InvalidAuthToken("Email account linking is disabled")
                if not user.is_active:
                    raise InvalidAuthToken("User account is disabled")
            else:
                user = self._create_user(user_model, email, uid, first_name, last_name)

            profile = self._get_or_create_profile(user=user, uid=uid, avatar=avatar_url)
            if profile.uid and profile.uid != uid:
                raise InvalidAuthToken("Account is already linked to a different UID")
            return user, profile

    def authenticate(self, request):
        id_token = self._extract_token(request)
        if not id_token:
            return None

        try:
            authenticated_user = self._verify_token(id_token)
        except APIException:
            raise
        except ValueError as e:
            raise InvalidAuthToken() from e

        if not isinstance(authenticated_user, Mapping):
            raise InvalidAuthToken()

        uid = authenticated_user.get("uid") or authenticated_user.get("sub")
        if not isinstance(uid, str) or not uid.strip():
            raise InvalidAuthToken("Authentication token is missing UID")
        uid = uid.strip()

        email = authenticated_user.get("email")
        if not isinstance(email, str) or "@" not in email:
            raise InvalidAuthToken("Authentication token is missing a valid email")
        email = email.strip()

        # Require verified email before any email-keyed lookup or account linking.
        if authenticated_user.get("email_verified") is not True:
            raise EmailNotVerified()

        avatar_url = authenticated_user.get("picture")
        display_name = authenticated_user.get("name")
        first_name, last_name = (
            self.convert_user_display_name(display_name)
            if isinstance(display_name, str) and display_name.strip()
            else ("", "")
        )

        user, profile = self._resolve_user_and_profile(
            uid=uid,
            email=email,
            avatar_url=avatar_url,
            first_name=first_name,
            last_name=last_name,
        )

        user_update_fields = ["last_login"]
        if first_name or last_name:
            if hasattr(user, "first_name"):
                max_len = user._meta.get_field("first_name").max_length or 150
                trimmed_first = first_name[:max_len]
                if user.first_name != trimmed_first:
                    user.first_name = trimmed_first
                    user_update_fields.append("first_name")
            if hasattr(user, "last_name"):
                max_len = user._meta.get_field("last_name").max_length or 150
                trimmed_last = last_name[:max_len]
                if user.last_name != trimmed_last:
                    user.last_name = trimmed_last
                    user_update_fields.append("last_name")

        profile_update_fields = []
        if avatar_url and profile.photo_url != avatar_url:
            profile.photo_url = avatar_url
            profile_update_fields.append("photo_url")
        phone_number = authenticated_user.get("phone_number")
        if phone_number and profile.phone_number != phone_number:
            profile.phone_number = phone_number
            profile_update_fields.append("phone_number")
        if (
            isinstance(display_name, str)
            and display_name.strip()
            and profile.display_name != display_name
        ):
            profile.display_name = display_name
            profile_update_fields.append("display_name")
        if profile_update_fields:
            if hasattr(profile, "updated_at"):
                profile_update_fields.append("updated_at")
            profile.save(update_fields=profile_update_fields)

        user.last_login = timezone.now()
        user.save(update_fields=user_update_fields)

        return user, None

    @abc.abstractmethod
    def _get_or_create_profile(self, user, uid, avatar):
        raise NotImplementedError("This method should be implemented in child class")

    def convert_user_display_name(self, display_name: str):
        parts = display_name.strip().split(None, 1)
        if not parts:
            return "", ""
        first_name = parts[0]
        last_name = parts[1] if len(parts) > 1 else ""
        return first_name, last_name

    @abc.abstractmethod
    def _verify_token(self, id_token):
        raise NotImplementedError("This method should be implemented in child class")
