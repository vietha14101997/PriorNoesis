def process(authorized, validate, execute):
    if authorized:
        validate()
        execute()
