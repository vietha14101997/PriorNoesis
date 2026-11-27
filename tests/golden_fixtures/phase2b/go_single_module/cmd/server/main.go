package main

import (
	"example.com/authsvc/pkg/auth"
)

type ServerConfig struct {
	Addr string
}

func defaultConfig() ServerConfig {
	return ServerConfig{Addr: ":8080"}
}

func runServer(cfg ServerConfig) {
	_ = cfg.Addr
	svc := auth.NewService()
	_ = svc.Authenticate("u1")
}

func main() {
	cfg := defaultConfig()
	runServer(cfg)
}
