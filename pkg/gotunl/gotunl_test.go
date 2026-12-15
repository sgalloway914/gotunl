package gotunl

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tidwall/gjson"
)

const testConf = `{"organization_id":"org1","user_id":"user1","server_id":"srv1",
"sso_auth":true,"password_mode":null,"token_ttl":2592000,"sync_hosts":["https://h.example"],
"sync_token":"tok","sync_secret":"sec","sync_hash":"hash","dynamic_firewall":false,
"server_box_public_key":"boxkey",
"server_public_key":["-----BEGIN RSA PUBLIC KEY-----","AAAA","-----END RSA PUBLIC KEY-----"]}`

func testGotunl(conf string) Gotunl {
	return Gotunl{Profiles: map[string]profile{"p1": {ID: 1, Conf: conf}}}
}

// fakeService serves the Pritunl service API on a unix socket. The handler
// receives every request.
func fakeService(t *testing.T, h http.HandlerFunc) Gotunl {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("service uses a TCP port on windows")
	}
	dir, err := os.MkdirTemp("", "gt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "s.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	g := testGotunl(testConf)
	g.service = "http://unix/"
	g.unixSocket = sock
	return g
}

func TestAddProfileFields(t *testing.T) {
	g := testGotunl(testConf)
	out := g.addProfileFields(`{"id":"p1"}`, "p1")

	for path, want := range map[string]string{
		"id":                    "p1",
		"org_id":                "org1",
		"user_id":               "user1",
		"server_id":             "srv1",
		"sync_token":            "tok",
		"sync_secret":           "sec",
		"sync_hash":             "hash",
		"server_box_public_key": "boxkey",
		"sync_hosts.0":          "https://h.example",
	} {
		if got := gjson.Get(out, path).String(); got != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
	if !gjson.Get(out, "sso_auth").Bool() {
		t.Error("sso_auth not copied")
	}
	if got := gjson.Get(out, "token_ttl").Int(); got != 2592000 {
		t.Errorf("token_ttl = %d", got)
	}
	if gjson.Get(out, "dynamic_firewall").Type != gjson.False {
		t.Error("dynamic_firewall false not preserved as a boolean")
	}
	wantKey := "-----BEGIN RSA PUBLIC KEY-----\nAAAA\n-----END RSA PUBLIC KEY-----"
	if got := gjson.Get(out, "server_public_key").String(); got != wantKey {
		t.Errorf("server_public_key = %q, want newline-joined PEM", got)
	}
	if gjson.Get(out, "password_mode").Exists() {
		t.Error("password_mode must not be forwarded")
	}
	if gjson.Get(out, "disable_dns").Exists() {
		t.Error("fields absent from the profile must not be invented")
	}
}

func TestRedactEvent(t *testing.T) {
	in := `{"type":"update","data":{"id":"p1","registration_key":"abc","password":"hunter2"}}`
	out := redactEvent(in)
	if strings.Contains(out, "abc") || strings.Contains(out, "hunter2") {
		t.Errorf("secret survived redaction: %s", out)
	}
	if gjson.Get(out, "data.id").String() != "p1" {
		t.Errorf("non-secret data lost: %s", out)
	}
}

func TestOpenBrowserRejectsNonHTTP(t *testing.T) {
	for _, u := range []string{"file:///etc/passwd", "javascript:alert(1)", "ssh://host", "https://", "not a url", ""} {
		if err := openBrowser(u); err == nil {
			t.Errorf("openBrowser(%q) = nil, want refusal", u)
		}
	}
}

func TestMakeReqNon200IsError(t *testing.T) {
	g := fakeService(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusUnauthorized)
	})
	_, err := g.makeReq("GET", "profile", "")
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("err = %v, want HTTP 401 error", err)
	}
}

func TestPing(t *testing.T) {
	g := fakeService(t, func(w http.ResponseWriter, r *http.Request) {})
	if !g.Ping() {
		t.Error("Ping() = false against a healthy service")
	}
}

func TestMakeReqSendsAuthHeaders(t *testing.T) {
	var gotKey, gotUA atomic.Value
	g := fakeService(t, func(w http.ResponseWriter, r *http.Request) {
		gotKey.Store(r.Header.Get("Auth-Key"))
		gotUA.Store(r.Header.Get("User-Agent"))
	})
	g.authKey = "k123"
	if _, err := g.makeReq("GET", "ping", ""); err != nil {
		t.Fatal(err)
	}
	if gotKey.Load() != "k123" || gotUA.Load() != "pritunl" {
		t.Errorf("headers key=%v ua=%v", gotKey.Load(), gotUA.Load())
	}
}

func profileHandler(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(body))
	}
}

func TestWaitForConnectionRequiresClientAddr(t *testing.T) {
	// status "connected" with no client address is not a working tunnel.
	g := fakeService(t, profileHandler(`{"p1":{"status":"connected","client_addr":""}}`))
	err := g.waitForConnection(context.Background(), nil, "p1", 2500*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "timed out") {
		t.Fatalf("err = %v, want timeout", err)
	}
}

func TestWaitForConnectionConnected(t *testing.T) {
	g := fakeService(t, profileHandler(`{"p1":{"status":"connected","client_addr":"10.0.0.2/24","server_addr":"1.2.3.4"}}`))
	if err := g.waitForConnection(context.Background(), nil, "p1", 5*time.Second); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
}

func TestWaitForConnectionDroppedProfile(t *testing.T) {
	g := fakeService(t, profileHandler(`{}`))
	err := g.waitForConnection(context.Background(), nil, "p1", 15*time.Second)
	if err == nil || !strings.Contains(err.Error(), "dropped") {
		t.Fatalf("err = %v, want dropped-profile error", err)
	}
}

func TestWaitForConnectionServiceErrorEvent(t *testing.T) {
	g := fakeService(t, profileHandler(`{"p1":{"status":"authenticating"}}`))
	events := make(chan serviceEvent, 1)
	events <- serviceEvent{Type: "timeout_error", Data: []byte(`{"id":"p1"}`)}
	err := g.waitForConnection(context.Background(), events, "p1", 5*time.Second)
	if err == nil || !strings.Contains(err.Error(), "timeout_error") {
		t.Fatalf("err = %v, want timeout_error", err)
	}
}

func TestWaitForConnectionIgnoresOtherProfileEvents(t *testing.T) {
	g := fakeService(t, profileHandler(`{"p1":{"status":"connected","client_addr":"10.0.0.2/24"}}`))
	events := make(chan serviceEvent, 1)
	events <- serviceEvent{Type: "connection_error", Data: []byte(`{"id":"other"}`)}
	if err := g.waitForConnection(context.Background(), events, "p1", 5*time.Second); err != nil {
		t.Fatalf("event for another profile aborted the connect: %v", err)
	}
}
