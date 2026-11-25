class JsonHandler:
    def process(self, token: str) -> bool:
        return token.startswith("ok_")


def create_handler() -> JsonHandler:
    return JsonHandler()


def validate_token(token: str) -> bool:
    handler = create_handler()
    return handler.process(token)
