from py.auth import Policy, normalize_key


class AuthGuard(Policy):
    def check(self, key: str) -> str:
        return normalize_key(key)


def create_guard() -> AuthGuard:
    return AuthGuard()


def verify_req(key: str) -> str:
    guard = create_guard()
    return guard.check(key)
