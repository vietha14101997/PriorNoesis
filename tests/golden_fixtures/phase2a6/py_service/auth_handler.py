from auth_base import BaseAuthenticator, TokenError, format_claim


class JwtAuthenticator(BaseAuthenticator):
    def authenticate(self, raw: str) -> str:
        return format_claim(raw)


def create_authenticator() -> JwtAuthenticator:
    return JwtAuthenticator()


def login_user(raw: str) -> str:
    auth = create_authenticator()
    return auth.authenticate(raw)


def default_error() -> TokenError:
    return TokenError()
