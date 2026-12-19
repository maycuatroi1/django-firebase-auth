from collections.abc import Mapping

from supabase import Client

from abstract_auth.abstract_auth import AbstractAuthentication, InvalidAuthToken
from django_supabase_auth import SUPABASE_KEY, SUPABASE_URL
from django_supabase_auth.models import SupabaseAuthProfile


class SupabaseAuth(AbstractAuthentication):
    profile_model = SupabaseAuthProfile
    allow_email_linking_setting = "SUPABASE_AUTH_ALLOW_EMAIL_LINKING"

    def _get_or_create_profile(self, user, uid, avatar=None):
        profile, created = SupabaseAuthProfile.objects.get_or_create(
            user=user,
            defaults={"uid": uid, "photo_url": avatar},
        )
        if not created:
            if profile.uid and profile.uid != uid:
                raise InvalidAuthToken(
                    "Account is already linked to a different Supabase UID"
                )
            update_fields = []
            if not profile.uid:
                profile.uid = uid
                update_fields.append("uid")
            if avatar and profile.photo_url != avatar:
                profile.photo_url = avatar
                update_fields.append("photo_url")
            if update_fields:
                profile.save(update_fields=update_fields + ["updated_at"])
        return profile

    def _verify_token(self, id_token):
        client = Client(supabase_url=SUPABASE_URL, supabase_key=SUPABASE_KEY)
        response = client.auth.get_user(id_token)
        if isinstance(response, Mapping):
            return response
        supa_user = getattr(response, "user", None)
        if supa_user is None:
            raise InvalidAuthToken()
        metadata = getattr(supa_user, "user_metadata", None) or {}
        return {
            "uid": getattr(supa_user, "id", None),
            "email": getattr(supa_user, "email", None),
            "email_verified": bool(getattr(supa_user, "email_confirmed_at", None)),
            "name": metadata.get("full_name") or metadata.get("name"),
            "picture": metadata.get("avatar_url") or metadata.get("picture"),
            "phone_number": getattr(supa_user, "phone", None),
        }
