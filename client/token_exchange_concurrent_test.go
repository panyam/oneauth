package client

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Two exchanges must be in flight at once: the server answers neither until it
// has both.
func TestTokenExchange_RunsConcurrently(t *testing.T) {
	arrived, release := make(chan struct{}, 2), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		<-release
		fmt.Fprint(w, `{"access_token":"t","token_type":"Bearer","expires_in":60}`)
	}))
	defer srv.Close()
	c := NewAuthClient(srv.URL, nil)
	errs := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := c.TokenExchange(context.Background(), &TokenExchangeRequest{ClientID: "a", ClientSecret: "s", SubjectToken: "t", SubjectTokenType: "jwt"})
			errs <- err
		}()
	}
	timeout := time.After(5 * time.Second)
	both := true
	for range 2 {
		select {
		case <-arrived:
		case <-timeout:
			both = false
		}
	}
	close(release)
	for range 2 {
		if err := <-errs; err != nil {
			t.Error(err)
		}
	}
	if !both {
		t.Fatal("the second exchange waited for the first")
	}
}
