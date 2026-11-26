class TokenError:
    def code(self) -> int:
        return 401


class BaseAuthenticator:
    def scheme(self) -> str:
        return "bearer"


def format_claim(subject: str) -> str:
    return subject.strip()
