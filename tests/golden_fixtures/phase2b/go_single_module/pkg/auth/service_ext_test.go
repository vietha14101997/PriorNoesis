package auth_test

import "example.com/authsvc/pkg/auth"

func TestBlackBox() {
	_ = auth.ShadowImport(1)
	svc := auth.NewService()
	_ = svc.Authenticate("bb")
}
