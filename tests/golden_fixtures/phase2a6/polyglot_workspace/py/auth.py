class Policy:
    def allow(self) -> bool:
        return True


def normalize_key(k: str) -> str:
    return k.strip()
