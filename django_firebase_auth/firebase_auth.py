"""Firebase ID token authentication for Django REST Framework."""

import firebase_admin.auth
from firebase_admin import exceptions as firebase_exceptions

from abstract_auth.abstract_auth import (
    AbstractAuthentication,
    FirebaseError,
    InvalidAuthToken,
    TokenExpired,
)
from django_firebase_auth.models import UserFirebaseProfile


class FirebaseAuthentication(AbstractAuthentication):
    token_post_index_name = "firebase_auth_token"
    profile_model = UserFirebaseProfile

    def _get_or_create_profile(self, user, uid, avatar=None):
        profile, created = UserFirebaseProfile.objects.get_or_create(
            user=user,
            defaults={
                "uid": uid,
                "photo_url": avatar,
            },
        )
        if not created:
            if profile.uid and profile.uid != uid:
                raise InvalidAuthToken(
                    "Account is already linked to a different Firebase UID"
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
        try:
            return firebase_admin.auth.verify_id_token(
                id_token, check_revoked=True, clock_skew_seconds=5
            )
        except firebase_admin.auth.ExpiredIdTokenError as e:
            raise TokenExpired() from e
        except (
            firebase_admin.auth.RevokedIdTokenError,
            firebase_admin.auth.InvalidIdTokenError,
            firebase_admin.auth.UserDisabledError,
            ValueError,
        ) as e:
            raise InvalidAuthToken() from e
        except firebase_exceptions.FirebaseError as e:
            raise FirebaseError(str(e)) from e
