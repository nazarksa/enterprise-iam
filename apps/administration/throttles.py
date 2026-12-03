from rest_framework.throttling import SimpleRateThrottle


class IdentityActionThrottle(SimpleRateThrottle):
    scope = "identity_actions"

    def get_cache_key(self, request, view) -> str:
        return self.cache_format % {"scope": self.scope, "ident": self.get_ident(request)}
