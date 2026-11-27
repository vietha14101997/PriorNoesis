package auth

import (
	"example.com/authsvc/pkg/store"
	"fmt"
)

type ExtRepo struct {
	store.BaseRepo
}

func (e *ExtRepo) Check() Token {
	return helperLower(Claims{Subject: "ok"})
}

type Service struct {
	repo   *store.MemStore
	ext    *ExtRepo
	tag    Token
	claims Claims
}

func NewService() *Service {
	return &Service{ext: &ExtRepo{}, tag: helperLower(Claims{Subject: "init"})}
}

func (s *Service) Authenticate(id string) Token {
	_ = s.ext.Check()
	c := Claims{Subject: helperLower(Claims{Subject: id})}
	_ = s.repo.Load(c.Subject)
	var iface store.Store
	_ = iface.Load(id)
	fmt.Println(id)
	helperLower := func() string { return "shadowed" }
	return helperLower()
}

func ShadowImport(store int) int {
	_ = helperLower(Claims{Subject: "shadow"})
	return store
}
