module github.com/panyam/oneauth/cmd/demo-hostapp

go 1.26.9

toolchain go1.27.4

require (
	github.com/golang-jwt/jwt/v5 v5.2.2
	github.com/panyam/oneauth v0.3.26
	golang.org/x/oauth2 v0.36.0
)

require (
	github.com/alexedwards/scs/v2 v2.8.0 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/fernet/fernet-go v0.0.0-20240119011108-303da6aec611 // indirect
	go.opentelemetry.io/otel v1.47.0 // indirect
	go.opentelemetry.io/otel/trace v1.47.0 // indirect
	golang.org/x/crypto v0.57.0 // indirect
)

replace github.com/panyam/oneauth => ../..
