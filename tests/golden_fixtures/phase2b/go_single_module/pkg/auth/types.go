package auth

type Token = string

type Claims struct {
	Subject string
}

func helperLower(c Claims) Token {
	return c.Subject
}
