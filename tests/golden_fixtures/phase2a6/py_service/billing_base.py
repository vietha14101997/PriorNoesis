class Money:
    def cents(self) -> int:
        return 100


class BasePricer:
    def currency_code(self) -> str:
        return "USD"


def round_cents(amount: int) -> int:
    return amount
