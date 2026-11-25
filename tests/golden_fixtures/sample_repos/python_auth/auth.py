from handlers import validate_token


class AuthService:
    def authenticate(self, token: str) -> bool:
        if not token:
            return False
        return validate_token(token)
