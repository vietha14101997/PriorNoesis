from billing_base import BasePricer, Money, round_cents


class InvoicePricer(BasePricer):
    def total(self, amount: int) -> int:
        return round_cents(amount)


def create_pricer() -> InvoicePricer:
    return InvoicePricer()


def quote_invoice(amount: int) -> int:
    pricer = create_pricer()
    return pricer.total(amount)


def zero_money() -> Money:
    return Money()
