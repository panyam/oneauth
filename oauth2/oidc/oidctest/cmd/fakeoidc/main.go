// Command fakeoidc serves oidctest's fake OpenID Provider from a seed file,
// for an exercise that runs an app outside the Go test process, such as one
// in a container or a kind cluster. It stands in for Entra ID, Okta or any
// other OpenID Connect issuer.
//
//	go run github.com/panyam/oneauth/oauth2/oidc/oidctest/cmd/fakeoidc \
//	  --seed seed.json --addr 127.0.0.1:7080 \
//	  --listen 0.0.0.0:7443 --base-url https://192.168.1.5:7443 \
//	  --tls-cert fake.pem --tls-key fake.key
//
// The seed file is JSON:
//
//	{"clients": [{"id": "app", "secret": "s", "redirect_uris": ["https://localhost/signin/oidc/callback/"]}],
//	 "users": [{"sub": "u-in", "claims": {"email": "in@example.com", "email_verified": true, "groups": ["g-allowed"]}}],
//	 "groups_overage": false}
//
// Each client's redirect URIs must equal what the app sends, as the fake
// compares them exactly. A client with an empty secret is public.
// groups_overage leaves "groups" out of ID tokens as Entra does past 200
// groups (oidctest.WithGroupsOverage).
//
// --addr serves the control requests, in plain HTTP, on an address that
// should stay on loopback:
//
//   - GET / answers JSON naming "issuer" (the URL an app is configured with)
//     and "graph" (the Graph root for groups overage).
//   - POST /signin-as with form field sub picks who the next /authorize
//     signs in, as Server.SignInAs. An unknown sub is 404.
//   - POST /approve with user_code and sub approves a device code, as
//     Server.Approve, and POST /deny with user_code refuses one. A code
//     the fake cannot answer is 404.
//
// --listen and --base-url set where the fake listens and its issuer URL, as
// oidctest.WithListener and WithBaseURL do. --tls-cert and --tls-key name a
// PEM certificate and its key, and with both the fake serves HTTPS. The
// certificate has to name the address the app dials, and an app off
// loopback needs HTTPS, since an OIDC client refuses a plain-HTTP issuer
// there.
//
// It is a test tool. Nothing in it is safe to expose beyond a test network.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"testing"
	"time"

	"github.com/panyam/oneauth/oauth2/oidc/oidctest"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stderr, nil); err != nil {
		log.Fatal(err)
	}
}

// seed is the seed file's shape.
type seed struct {
	Clients []struct {
		ID           string   `json:"id"`
		Secret       string   `json:"secret"`
		RedirectURIs []string `json:"redirect_uris"`
	} `json:"clients"`
	Users []struct {
		Sub    string         `json:"sub"`
		Claims map[string]any `json:"claims"`
	} `json:"users"`
	GroupsOverage bool `json:"groups_overage"`
}

// process stands in for the testing.TB that oidctest.New takes. The fake
// only registers a cleanup and reports a bad option, and run closes the
// fake itself.
type process struct{ testing.TB }

func (process) Helper()                   {}
func (process) Cleanup(func())            {}
func (process) Fatal(a ...any)            { panic(fmt.Sprint(a...)) }
func (process) Fatalf(f string, a ...any) { panic(fmt.Sprintf(f, a...)) }

// run serves the fake and its control address until ctx ends. It calls
// ready, when set, with the control address once both are up.
func run(ctx context.Context, args []string, stderr io.Writer, ready func(control string)) (err error) {
	fs := flag.NewFlagSet("fakeoidc", flag.ContinueOnError)
	fs.SetOutput(stderr)
	seedFile := fs.String("seed", "", "the seed file: clients, users and their claims")
	addr := fs.String("addr", "127.0.0.1:0", "where to serve the control requests")
	listen := fs.String("listen", "", "where the fake listens; empty means a fresh 127.0.0.1 port")
	baseURL := fs.String("base-url", "", "the issuer URL, the origin of every endpoint; empty means its listen address")
	certFile := fs.String("tls-cert", "", "a PEM certificate the fake serves HTTPS with, naming the address the app dials")
	keyFile := fs.String("tls-key", "", "the PEM key for --tls-cert")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *seedFile == "" {
		return errors.New("fakeoidc: --seed is required")
	}
	b, err := os.ReadFile(*seedFile) // #nosec G304 -- the seed file the caller names
	if err != nil {
		return err
	}
	var sd seed
	if err := json.Unmarshal(b, &sd); err != nil {
		return fmt.Errorf("fakeoidc: --seed %s: %w", *seedFile, err)
	}
	if len(sd.Clients) == 0 {
		return fmt.Errorf("fakeoidc: --seed %s names no client", *seedFile)
	}
	var opts []oidctest.Option
	for _, c := range sd.Clients {
		opts = append(opts, oidctest.WithClient(c.ID, c.Secret, c.RedirectURIs...))
	}
	if sd.GroupsOverage {
		opts = append(opts, oidctest.WithGroupsOverage())
	}
	if *listen != "" {
		l, err := net.Listen("tcp", *listen)
		if err != nil {
			return err
		}
		opts = append(opts, oidctest.WithListener(l))
	}
	if *baseURL != "" {
		opts = append(opts, oidctest.WithBaseURL(*baseURL))
	}
	if (*certFile == "") != (*keyFile == "") {
		return errors.New("fakeoidc: HTTPS needs both --tls-cert and --tls-key")
	}
	if *certFile != "" {
		cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
		if err != nil {
			return fmt.Errorf("fakeoidc: %w", err)
		}
		opts = append(opts, oidctest.WithTLS(&tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}))
	}
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("fakeoidc: %v", r)
		}
	}()
	iss := oidctest.New(process{}, opts...)
	defer iss.Close()
	for _, u := range sd.Users {
		iss.AddUser(u.Sub, u.Claims)
	}

	cl, err := net.Listen("tcp", *addr)
	if err != nil {
		return err
	}
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: control(iss)}
	fmt.Fprintf(stderr, "fakeoidc: an issuer at %s, answering at http://%s\n", iss.URL, cl.Addr())
	if ready != nil {
		ready("http://" + cl.Addr().String())
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	if err := srv.Serve(cl); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// control serves the control requests the package comment lists.
func control(iss *oidctest.Server) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": iss.URL, "graph": iss.GraphURL()})
	})
	mux.HandleFunc("POST /signin-as", func(w http.ResponseWriter, r *http.Request) {
		sub := r.FormValue("sub")
		defer func() {
			if recover() != nil {
				http.Error(w, "no such user "+sub, http.StatusNotFound)
			}
		}()
		iss.SignInAs(sub)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /approve", func(w http.ResponseWriter, r *http.Request) {
		if !iss.Approve(r.FormValue("user_code"), r.FormValue("sub")) {
			http.Error(w, "no pending device code "+r.FormValue("user_code")+" for a known user", http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /deny", func(w http.ResponseWriter, r *http.Request) {
		if !iss.Deny(r.FormValue("user_code")) {
			http.Error(w, "no pending device code "+r.FormValue("user_code"), http.StatusNotFound)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}
