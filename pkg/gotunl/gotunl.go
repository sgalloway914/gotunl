package gotunl

import (
	"bytes"
	"context"
	b64 "encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
	"golang.org/x/term"
)

type profile struct {
	Path string
	ID   int
	Conf string
}

func (p profile) sso() bool {
	return gjson.Get(p.Conf, "sso_auth").Bool()
}

type Gotunl struct {
	authKey    string
	profPath   string
	service    string
	unixSocket string
	Profiles   map[string]profile
	Debug      bool
}

func _getKey() string {
	keyPath := ""
	if runtime.GOOS == "windows" {
		keyPath = "c:\\ProgramData\\Pritunl\\auth"
	} else {
		keyPath = "/var/run/pritunl.auth"
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		key, err := os.ReadFile(keyPath)
		if err != nil {
			log.Fatalf("Error getting key: %s\n", err)
		}
		return string(key)
	}
	return ""
}

func _getProfilePath() string {
	home := ""
	profPath := ""
	switch oS := runtime.GOOS; oS {
	case "darwin":
		home = os.Getenv("HOME")
		profPath = home + "/Library/Application Support/pritunl/profiles"
	case "windows":
		home = os.Getenv("APPDATA")
		profPath = home + "\\pritunl\\profiles"
	case "linux":
		home = os.Getenv("HOME")
		profPath = home + "/.config/pritunl/profiles"
	}
	if _, err := os.Stat(profPath); !os.IsNotExist(err) {
		return profPath
	}
	return ""
}

func New() *Gotunl {
	service := ""
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		service = "http://unix/"
	} else {
		service = "http://localhost:9770/"
	}
	g := Gotunl{_getKey(), _getProfilePath(), service, "/var/run/pritunl.sock", map[string]profile{}, false}
	g.loadProfiles()
	return &g
}

func (g Gotunl) httpClient() *http.Client {
	// pritunl now uses unix sockets for linux and MacOS.
	// ref: https://gist.github.com/teknoraver/5ffacb8757330715bcbcc90e6d46ac74
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		return &http.Client{
			Transport: &http.Transport{
				DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
					return net.Dial("unix", g.unixSocket)
				},
			},
		}
	}
	return &http.Client{}
}

func (g Gotunl) makeReq(verb string, endpoint string, data string) (string, error) {
	endpointURL := g.service + endpoint
	req, err := http.NewRequest(verb, endpointURL, bytes.NewBuffer([]byte(data)))
	if err != nil {
		return "", fmt.Errorf("making request: %w", err)
	}
	req.Header.Set("User-Agent", "pritunl")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Auth-Key", g.authKey)
	client := g.httpClient()
	res, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("making request (do): %w", err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s %s: HTTP %d: %s", verb, endpoint, res.StatusCode, strings.TrimSpace(string(body)))
	}
	return string(body), nil
}

func (g Gotunl) CheckStatus() string {
	s, _ := g.makeReq("GET", "status", "")
	return gjson.Get(s, "status").String()
}

func (g Gotunl) Ping() bool {
	_, err := g.makeReq("GET", "ping", "")
	return err == nil
}

func (g Gotunl) GetConnections() string {
	cons, err := g.makeReq("GET", "profile", "")
	if err != nil {
		log.Fatalf("Error getting connections: %s\n", err)
	}
	return cons
}

func (g Gotunl) StopConnections() {
	if _, err := g.makeReq("POST", "stop", ""); err != nil {
		log.Fatalf("Error stopping connections: %s\n", err)
	}
}

func (g Gotunl) loadProfiles() {
	res, _ := filepath.Glob(g.profPath + "/*.conf")
	for i, f := range res {
		c := i + 1
		prof := strings.Split(filepath.Base(f), ".")[0]
		conf, err := os.ReadFile(f)
		if err != nil {
			log.Fatalf("Error loading profiles: %s\n", err)
		}
		config := string(conf)                        // keep the whole config file to use later, instead of reading the file again.
		if gjson.Get(config, "name").String() == "" { // If "name": null it will set the name automatically.
			user := gjson.Get(config, "user").String()
			server := gjson.Get(config, "server").String()
			config, _ = sjson.Set(config, "name", fmt.Sprintf("%v (%v)", user, server))
		}
		g.Profiles[prof] = profile{f, c, config}
	}
}

func (g Gotunl) GetProfile(id string) (string, string) {
	auth := ""
	key := ""
	g.loadProfiles()
	prof := g.Profiles[id]
	ovpnFile := strings.Replace(prof.Path, id+".conf", id+".ovpn", 1)
	ovpn, err := os.ReadFile(ovpnFile)
	if err != nil {
		log.Fatalf("Error getting profile: %s\n", err)
	}
	for _, l := range strings.Split(string(ovpn), "\n") {
		if strings.Contains(l, "auth-user-pass") && len(l) <= 17 { //check if it needs credentials and they are not provided as parameter
			auth = "creds"
		}
	}
	mode := gjson.Get(prof.Conf, "password_mode").String()
	if auth != "" && strings.Contains(prof.Conf, "password_mode") && mode != "" {
		auth = mode
	}
	if runtime.GOOS == "darwin" && mode != "" {
		command := "security find-generic-password -w -s pritunl -a " + id
		out, err := exec.Command("bash", "-c", command).Output()
		if err != nil {
			if strings.Contains("exit status 36", err.Error()) {
				log.Println("There was an error accessing the Keychain (probably connected through SSH)")
				log.Fatal("Run '/usr/bin/security unlock-keychain' to unlock the Keychain and try again")
			}
			log.Fatalf("Error getting profiles (find-generic-password): %s\n", err)
		}
		res, err := b64.StdEncoding.DecodeString(string(out))
		if err != nil {
			log.Fatalf("Error decoding base64: %s\n", err)
		}
		key = string(res)
	}
	vpn := string(ovpn) + "\n" + key
	return vpn, auth

}

func (g Gotunl) ConnectProfile(id string, user string, password string) {
	data := fmt.Sprintf(`{"id": "%v", "reconnect": true, "timeout": true}`, id)
	ovpn, auth := g.GetProfile(id)
	if (auth != "") && (user == "" || password == "") {
		auth_method := auth[len(auth)-3:]
		if auth_method == "otp" || auth_method == "pin" {
			var otp string
			user = "pritunl"
			if password == "" {
				fmt.Printf("Enter the PIN: ")
				pass, err := term.ReadPassword(int(os.Stdin.Fd()))
				if err != nil {
					log.Fatalf("\nError connecting to profile (ReadPassword): %s\n", err)
				}
				if strings.Contains(auth, "otp_pin") {
					fmt.Printf("\nEnter the OTP code: ")
					fmt.Scanln(&otp)
				}
				password = string(pass) + otp
			}
		}
		if user == "" {
			fmt.Printf("Enter the username: ")
			fmt.Scanln(&user)

		}
		if password == "" {
			fmt.Printf("Enter the password: ")
			pass, _ := term.ReadPassword(int(os.Stdin.Fd()))
			password = string(pass)
		}
	}
	data, _ = sjson.Set(data, "username", user)
	data, _ = sjson.Set(data, "password", password)
	data, _ = sjson.Set(data, "data", ovpn)
	data = g.addProfileFields(data, id)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	events, err := g.subscribeEvents(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Warning: could not open service event stream (%s); single sign-on links will not be shown\n", err)
	}
	if _, err := g.makeReq("POST", "profile", data); err != nil {
		log.Fatalf("Error connecting to profile: %s\n", err)
	}
	if err := g.waitForConnection(ctx, events, id, connectTimeout); err != nil {
		cancel()
		log.Fatalf("%s\n", err)
	}
}

// addProfileFields copies the profile settings the Pritunl client sends with a
// connect request. The service needs the sync and server key fields to run the
// single sign-on exchange with the server itself.
func (g Gotunl) addProfileFields(data string, id string) string {
	conf := g.Profiles[id].Conf
	data, _ = sjson.Set(data, "mode", "")
	if v := gjson.Get(conf, "organization_id"); v.Exists() {
		data, _ = sjson.SetRaw(data, "org_id", v.Raw)
	}
	for _, k := range []string{
		"user_id", "server_id", "sync_hosts", "sync_token", "sync_secret",
		"sync_hash", "remotes_data", "hide_ovpn", "dynamic_firewall",
		"geo_sort", "force_connect", "device_auth", "disable_gateway",
		"disable_dns", "disable_ipv6", "dco", "debug_output", "force_dns",
		"restrict_client", "sso_auth", "server_box_public_key", "token_ttl",
	} {
		if v := gjson.Get(conf, k); v.Exists() {
			data, _ = sjson.SetRaw(data, k, v.Raw)
		}
	}
	if v := gjson.Get(conf, "server_public_key"); v.IsArray() {
		var lines []string
		for _, l := range v.Array() {
			lines = append(lines, l.String())
		}
		data, _ = sjson.Set(data, "server_public_key", strings.Join(lines, "\n"))
	}
	return data
}

const connectTimeout = 3 * time.Minute

// serviceEvent is a message from the Pritunl service /events websocket.
type serviceEvent struct {
	Type string          `json:"type"`
	Data json.RawMessage `json:"data"`
}

// subscribeEvents opens the service event stream. Events are delivered on the
// returned channel until ctx is cancelled or the socket closes.
func (g Gotunl) subscribeEvents(ctx context.Context) (<-chan serviceEvent, error) {
	wsURL := "ws" + strings.TrimPrefix(g.service, "http") + "events"
	hdr := http.Header{}
	hdr.Set("User-Agent", "pritunl")
	hdr.Set("Auth-Key", g.authKey)
	hdr.Set("Auth-Token", g.authKey)
	conn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPClient: g.httpClient(),
		HTTPHeader: hdr,
	})
	if err != nil {
		return nil, err
	}
	ch := make(chan serviceEvent, 32)
	go func() {
		defer close(ch)
		defer conn.CloseNow()
		for {
			_, msg, err := conn.Read(ctx)
			if err != nil {
				return
			}
			var ev serviceEvent
			if json.Unmarshal(msg, &ev) != nil {
				continue
			}
			if g.Debug {
				fmt.Fprintf(os.Stderr, "[debug event] %s\n", redactEvent(string(msg)))
			}
			select {
			case ch <- ev:
			case <-ctx.Done():
				return
			}
		}
	}()
	return ch, nil
}

func redactEvent(s string) string {
	for _, k := range []string{"registration_key", "password"} {
		if gjson.Get(s, "data."+k).Exists() {
			s, _ = sjson.Set(s, "data."+k, "REDACTED")
		}
	}
	return s
}

// waitForConnection watches the service until the profile has a client
// address, printing status changes. For SSO profiles it prints and opens the
// browser auth URL the service sends as an sso_auth event.
func (g Gotunl) waitForConnection(ctx context.Context, events <-chan serviceEvent, id string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	lastStatus := ""
	openedURL := ""
	missing := 0
	for {
		select {
		case <-ctx.Done():
			if openedURL == "" && g.Profiles[id].sso() {
				return fmt.Errorf("timed out after %s: the service never issued a single sign-on URL", timeout)
			}
			return fmt.Errorf("timed out after %s waiting for connection (last status: %q)", timeout, lastStatus)
		case ev, ok := <-events:
			if !ok {
				events = nil // stream closed; keep polling
				continue
			}
			evID := gjson.GetBytes(ev.Data, "id").String()
			if evID != "" && evID != id {
				continue
			}
			switch ev.Type {
			case "sso_auth":
				u := gjson.GetBytes(ev.Data, "url").String()
				if u == "" || u == openedURL {
					continue
				}
				openedURL = u
				fmt.Printf("Single sign-on required. Complete authentication in your browser:\n  %s\n", u)
				if gjson.GetBytes(ev.Data, "open").Raw == "false" {
					// the service asked clients not to open the link
				} else if guiRunning() {
					fmt.Println("The Pritunl desktop app is running and will open the link itself.")
				} else {
					if err := openBrowser(u); err != nil {
						fmt.Printf("Could not open a browser (%s). Open the link above manually.\n", err)
					}
				}
			case "timeout_error", "offline_error", "connection_error", "handshake_timeout", "configuration_error", "inactive", "registration_required":
				return fmt.Errorf("connection failed: service reported %s", ev.Type)
			}
		case <-tick.C:
			cons, err := g.makeReq("GET", "profile", "")
			if err != nil {
				return fmt.Errorf("checking connection status: %w", err)
			}
			prof := gjson.Get(cons, id)
			status := prof.Get("status").String()
			if g.Debug && status != lastStatus {
				fmt.Fprintf(os.Stderr, "[debug %s] status=%q client_addr=%q sso_url_set=%v\n", time.Now().Format("15:04:05"), status, prof.Get("client_addr").String(), prof.Get("sso_url").String() != "")
			}
			if status != lastStatus && status != "" {
				fmt.Printf("Status: %s\n", status)
				lastStatus = status
			}
			if status == "" {
				// The profile can be absent briefly after the POST.
				if missing++; missing > 5 && openedURL == "" {
					return fmt.Errorf("connection failed: service dropped the profile (auth failed, denied or cancelled)")
				} else if missing > 5 {
					return fmt.Errorf("connection failed: service dropped the profile after single sign-on was requested")
				}
				continue
			}
			missing = 0
			// The service reports "connected" before the tunnel is up; the
			// client address is the real signal.
			if status == "connected" && prof.Get("client_addr").String() != "" {
				fmt.Printf("Connected (client %s, server %s)\n", prof.Get("client_addr").String(), prof.Get("server_addr").String())
				return nil
			}
		}
	}
}

// guiRunning reports whether the Pritunl desktop app is running. It listens to
// the same service events and opens the single sign-on link itself, and the
// link is single use, so opening it a second time gives a 404.
func guiRunning() bool {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("pgrep", "-x", "Pritunl").Run() == nil
	case "linux":
		return exec.Command("pgrep", "-x", "pritunl-client-electron").Run() == nil
	case "windows":
		out, err := exec.Command("tasklist", "/FI", "IMAGENAME eq Pritunl.exe", "/NH").Output()
		return err == nil && strings.Contains(string(out), "Pritunl.exe")
	}
	return false
}

// openBrowser opens an http(s) URL in the default browser.
func openBrowser(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("refusing to open non-http(s) URL")
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", raw)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", raw)
	default:
		cmd = exec.Command("xdg-open", raw)
	}
	return cmd.Start()
}

func (g Gotunl) DisconnectProfile(id string) {
	if _, err := g.makeReq("DELETE", "profile", `{"id": "`+id+`"}`); err != nil {
		log.Fatalf("Error disconnecting profile: %s\n", err)
	}
}
