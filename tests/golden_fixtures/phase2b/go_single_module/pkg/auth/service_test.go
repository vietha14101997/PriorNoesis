package auth

func TestWhiteBox() {
	_ = helperLower(Claims{Subject: "ok"})
	_ = ShadowImport(1)
	_ = NewService()
}
