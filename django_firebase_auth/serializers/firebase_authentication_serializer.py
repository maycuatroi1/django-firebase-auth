from django.utils.translation import gettext_lazy as _
from rest_framework import serializers
from rest_framework.exceptions import AuthenticationFailed


class FirebaseAuthTokenSerializer(serializers.Serializer):
    firebase_auth_token = serializers.CharField()

    def validate(self, attrs):
        firebase_auth_token = attrs.get("firebase_auth_token")
        if not firebase_auth_token:
            msg = _('Must include "firebase_auth_token".')
            raise serializers.ValidationError(msg, code="authorization")
        user = self.context.get("user")
        if not user or not getattr(user, "is_authenticated", False):
            raise AuthenticationFailed(_("Unable to authenticate with provided token."))
        attrs["user"] = user
        return attrs
