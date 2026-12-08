package client_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/owenthereal/upterm/cloud/client"
	"github.com/owenthereal/upterm/cloud/protocol"
)

// These fixtures exercise the client's decoding as well as its wire requests.
func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("../protocol/testdata/cloud-api-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixtures map[string]json.RawMessage
	if err := json.Unmarshal(data, &fixtures); err != nil {
		t.Fatal(err)
	}
	if len(fixtures[name]) == 0 {
		t.Fatalf("missing fixture %q", name)
	}
	return fixtures[name]
}

type readCall struct {
	name string
	path string
	auth string
	call func(context.Context, *client.Client) error
}

func readCalls() []readCall {
	return []readCall{
		{"login", "/v1/login", "Bearer " + pollSecret, func(ctx context.Context, c *client.Client) error { _, err := c.LoginInfo(ctx, pollSecret); return err }},
		{"sessions", "/v1/sessions", "Bearer " + pollSecret, func(ctx context.Context, c *client.Client) error {
			_, err := c.Sessions(ctx, pollSecret, "owner", "")
			return err
		}},
		{"keys", "/v1/relay-keys", "", func(ctx context.Context, c *client.Client) error { _, err := c.RelayKeys(ctx); return err }},
	}
}

func TestReadsSendOneBodylessGETAndDecodeFixtures(t *testing.T) {
	for _, call := range readCalls() {
		t.Run(call.name, func(t *testing.T) {
			fixture := "login_info"
			if call.name == "sessions" {
				fixture = "session_list_next"
			}
			if call.name == "keys" {
				fixture = "manifest_response_relay"
			}
			data := readFixture(t, fixture)
			var mu sync.Mutex
			var nonces []string
			requests := 0
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
				}
				if r.Method != "GET" || r.URL.Path != call.path || r.Header.Get("Authorization") != call.auth || len(body) != 0 || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.Header.Get("Content-Type") != "" || r.Header.Get("Accept") != "application/json" {
					t.Errorf("wrong read request: %s %s auth=%q length=%d encoding=%v body=%q headers=%v", r.Method, r.URL, r.Header.Get("Authorization"), r.ContentLength, r.TransferEncoding, body, r.Header)
				}
				response := data
				switch call.name {
				case "login":
					if r.URL.RawQuery != "" {
						t.Errorf("login query: %q", r.URL.RawQuery)
					}
				case "sessions":
					if r.URL.RawQuery != "after=33333333-3333-4333-8333-333333333333" {
						t.Errorf("session query: %q", r.URL.RawQuery)
					}
				case "keys":
					nonce := r.URL.Query().Get("nonce")
					if !protocol.ValidManifestNonce(nonce) || len(r.URL.Query()) != 1 {
						t.Errorf("manifest query: %q", r.URL.RawQuery)
					}
					mu.Lock()
					nonces = append(nonces, nonce)
					mu.Unlock()
					var manifest protocol.RelayKeyManifest
					if err := json.Unmarshal(data, &manifest); err != nil {
						t.Error(err)
					}
					manifest.Nonce = nonce
					response, err = json.Marshal(manifest)
					if err != nil {
						t.Error(err)
					}
				}
				mu.Lock()
				requests++
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(response)
			}))
			defer srv.Close()
			c := newClient(t, srv)
			ctx := context.Background()
			switch call.name {
			case "login":
				var want protocol.LoginInfo
				if err := json.Unmarshal(data, &want); err != nil {
					t.Fatal(err)
				}
				got, err := c.LoginInfo(ctx, pollSecret)
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("login: %+v, %v; want %+v", got, err, want)
				}
			case "sessions":
				var want protocol.SessionList
				if err := json.Unmarshal(data, &want); err != nil {
					t.Fatal(err)
				}
				got, err := c.Sessions(ctx, pollSecret, "owner", "33333333-3333-4333-8333-333333333333")
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Fatalf("sessions: %+v, %v; want %+v", got, err, want)
				}
			case "keys":
				var want protocol.RelayKeyManifest
				if err := json.Unmarshal(data, &want); err != nil {
					t.Fatal(err)
				}
				for range 2 {
					got, err := c.RelayKeys(ctx)
					if err != nil {
						t.Fatal(err)
					}
					mu.Lock()
					want.Nonce = nonces[len(nonces)-1]
					mu.Unlock()
					if !reflect.DeepEqual(got, want) {
						t.Fatalf("keys: %+v; want %+v", got, want)
					}
				}
			}
			mu.Lock()
			defer mu.Unlock()
			wantRequests := 1
			if call.name == "keys" {
				wantRequests = 2
				if len(nonces) != 2 || nonces[0] == nonces[1] {
					t.Fatalf("nonce reused: %v", nonces)
				}
			}
			if requests != wantRequests {
				t.Fatalf("requests=%d; want %d", requests, wantRequests)
			}
		})
	}
}

func TestReadFailuresKeepStatusAndNeverFollowRedirects(t *testing.T) {
	for _, call := range readCalls() {
		for _, response := range []struct {
			status int
			code   string
		}{{401, "invalid_credential"}, {403, "account_suspended"}, {429, "rate_limited"}, {307, ""}} {
			t.Run(fmt.Sprintf("%s/%d", call.name, response.status), func(t *testing.T) {
				srv, requests := loginServer(t, response.status, func(string) string { return fmt.Sprintf(`{"code":%q}`, response.code) })
				err := call.call(context.Background(), newClient(t, srv))
				var apiErr *client.APIError
				if !errors.As(err, &apiErr) || apiErr.StatusCode != response.status || apiErr.Code != response.code {
					t.Fatalf("failure: %v", err)
				}
				r := requests()
				if len(r) != 1 || r[0].method != "GET" || r[0].auth != call.auth || r[0].body != "" {
					t.Fatalf("redirected, retried or wrong request: %+v", r)
				}
				if call.name == "sessions" && r[0].uri != "/v1/sessions" {
					t.Fatalf("first page query: %+v", r)
				}
			})
		}
	}
}

func TestReadsRejectInvalidResponses(t *testing.T) {
	for _, call := range readCalls() {
		fixture := "login_info"
		if call.name == "sessions" {
			fixture = "session_list"
		}
		if call.name == "keys" {
			fixture = "manifest_response"
		}
		data := string(readFixture(t, fixture))
		invalid := strings.Replace(data, `"username":"owner"`, `"username":"OWNER"`, 1)
		if call.name == "sessions" {
			invalid = strings.Replace(data, "owner+work", "octo+work", 1)
		}
		// The fixture's nonce answers another request.
		if call.name == "keys" {
			invalid = data
		}
		for name, body := range map[string]string{"validation": invalid, "oversized": data + strings.Repeat(" ", 65536), "malformed": "{", "content type": data} {
			t.Run(call.name+"/"+name, func(t *testing.T) {
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					contentType := "application/json"
					if name == "content type" {
						contentType = "text/plain"
					}
					w.Header().Set("Content-Type", contentType)
					_, _ = io.WriteString(w, body)
				}))
				defer srv.Close()
				if err := call.call(context.Background(), newClient(t, srv)); !errors.Is(err, client.ErrInvalidResponse) {
					t.Fatalf("accepted invalid response: %v", err)
				}
			})
		}
	}
}

func TestReadsRejectInvalidInputWithoutSending(t *testing.T) {
	srv, requests := loginServer(t, 200, nil)
	c := newClient(t, srv)
	for _, credential := range []string{"", "has space", "has\nnewline", strings.Repeat("x", 4097)} {
		if _, err := c.LoginInfo(context.Background(), credential); !errors.Is(err, client.ErrInvalidRequest) {
			t.Errorf("login credential: %v", err)
		}
		if _, err := c.Sessions(context.Background(), credential, "owner", ""); !errors.Is(err, client.ErrInvalidRequest) {
			t.Errorf("sessions credential: %v", err)
		}
	}
	for _, cursor := range []string{"bad", "33333333-3333-4333-8333-333333333333&extra=1"} {
		if _, err := c.Sessions(context.Background(), pollSecret, "owner", cursor); !errors.Is(err, client.ErrInvalidRequest) {
			t.Errorf("cursor: %v", err)
		}
	}
	for _, username := range []string{"", "OWNER", "owner/other"} {
		if _, err := c.Sessions(context.Background(), pollSecret, username, ""); !errors.Is(err, client.ErrInvalidRequest) {
			t.Errorf("username: %v", err)
		}
	}
	var absent *client.Client
	for _, call := range readCalls() {
		if err := call.call(context.Background(), absent); !errors.Is(err, client.ErrInvalidRequest) {
			t.Errorf("nil %s: %v", call.name, err)
		}
	}
	if r := requests(); len(r) != 0 {
		t.Fatalf("invalid input sent: %+v", r)
	}
}

// A GET on a reused connection is normally replayable by net/http. Warm the
// actual transport, then lose the connection after the server receives the
// read. A transparent replay would turn this failure into a success.
func TestReadsNeverReplayAfterConnectionLoss(t *testing.T) {
	for _, call := range readCalls() {
		t.Run(call.name, func(t *testing.T) {
			data := readFixture(t, "login_info")
			var mu sync.Mutex
			var addresses []string
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				addresses = append(addresses, r.RemoteAddr)
				n := len(addresses)
				mu.Unlock()
				if n == 2 {
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					_ = conn.Close()
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(data)
			}))
			defer srv.Close()
			c := newClient(t, srv)
			if _, err := c.LoginInfo(context.Background(), pollSecret); err != nil {
				t.Fatalf("warm connection: %v", err)
			}
			if err := call.call(context.Background(), c); !errors.Is(err, client.ErrUnavailable) {
				t.Errorf("connection loss: %v", err)
			}
			mu.Lock()
			defer mu.Unlock()
			if len(addresses) != 2 {
				t.Fatalf("server received %d calls including warmup; want 2", len(addresses))
			}
			if addresses[0] != addresses[1] {
				t.Fatalf("connection was not reused: %v", addresses)
			}
		})
	}
}

func TestReadsPreserveCancellation(t *testing.T) {
	srv, requests := loginServer(t, 200, nil)
	c := newClient(t, srv)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, call := range readCalls() {
		if err := call.call(ctx, c); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: %v", call.name, err)
		}
	}
	if r := requests(); len(r) != 0 {
		t.Fatalf("sent canceled request: %+v", r)
	}
}
