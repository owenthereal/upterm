package client_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/owenthereal/upterm/cloud/client"
	"github.com/owenthereal/upterm/cloud/protocol"
	"golang.org/x/crypto/ssh"
)

const (
	accountID     = "11111111-1111-4111-8111-111111111111"
	destinationID = "22222222-2222-4222-8222-222222222222"
	sessionID     = "33333333-3333-4333-8333-333333333333"
	otherID       = "44444444-4444-4444-8444-444444444444"
	operationID   = "55555555-5555-4555-8555-555555555555"
	credential    = "sentinel-account-secret"
)

func request(t *testing.T) protocol.StartRequest {
	t.Helper()
	key, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(make([]byte, 32)).Public())
	if err != nil {
		t.Fatal(err)
	}
	return protocol.StartRequest{OperationID: operationID, DestinationName: "WoRK", RunPublicKey: key.Marshal(), RoutingID: "0123456789abcdefghij", CommandLabel: "sh", Capabilities: []string{"shell", "exec"}}
}

// relayKey is the relay host key the results pin, base64 as on the wire.
func relayKey(t *testing.T) string {
	t.Helper()
	seed := bytes.Repeat([]byte{7}, 32)
	key, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(seed).Public())
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(key.Marshal())
}

func resultJSONAt(t *testing.T, deadline time.Time) string {
	t.Helper()
	return fmt.Sprintf(`{"operation_id":%q,"session":{"account_id":%q,"session_id":%q},"destination_id":%q,"routing_id":"0123456789abcdefghij","canonical_address":"owner+work","activation_deadline":%q,"protocol":"cloud_v1","relay":{"host":"relay.example","port":2222,"host_keys":[%q]}}`,
		operationID, accountID, sessionID, destinationID, deadline.UTC().Format(time.RFC3339Nano), relayKey(t))
}

func resultJSON(t *testing.T) string {
	t.Helper()
	return resultJSONAt(t, time.Now().Add(120*time.Second))
}

func created(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = io.WriteString(w, body)
}

func TestStartUsesPublicContractOverHTTPS(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "POST" || r.URL.RequestURI() != "/v1/sessions" || r.Header.Get("Authorization") != "Bearer "+credential || r.Header.Get("Idempotency-Key") != operationID || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("incorrect start request metadata")
		}
		data, _ := io.ReadAll(r.Body)
		var body map[string]json.RawMessage
		if err := json.Unmarshal(data, &body); err != nil {
			t.Error(err)
		}
		if string(body["destination_name"]) != `"work"` || string(body["operation_id"]) != `"`+operationID+`"` || string(body["capabilities"]) != `["shell","exec"]` {
			t.Errorf("lost canonical name, operation or capabilities: %s", data)
		}
		for _, absent := range []string{"supersede_session_id", "force_command_label", "account_id", "login_id", "machine_label", "run_id", "destination"} {
			if body[absent] != nil {
				t.Errorf("start sent %s: %s", absent, data)
			}
		}
		if strings.Contains(string(data), credential) {
			t.Error("start sent the credential in its body")
		}
		created(w, resultJSON(t))
	}))
	defer srv.Close()
	c, err := client.New(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	req := request(t)
	got, err := c.Start(context.Background(), accountID, credential, req)
	if err != nil {
		t.Fatal(err)
	}
	if got.Session.SessionID != sessionID || got.Session.AccountID != accountID || got.DestinationID != destinationID || got.Relay.Host != "relay.example" || got.Relay.Port != 2222 || len(got.Relay.HostKeys) != 1 || calls.Load() != 1 {
		t.Fatalf("incorrect reservation: %+v", got)
	}
	if req.DestinationName != "WoRK" {
		t.Fatal("mutated caller's request")
	}
}

// A predecessor is named only when the caller names one, and the result must
// say it replaced exactly that one.
func TestStartSendsTheNamedPredecessor(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		var body map[string]json.RawMessage
		_ = json.Unmarshal(data, &body)
		if string(body["supersede_session_id"]) != `"`+otherID+`"` {
			t.Errorf("lost the predecessor: %s", data)
		}
		result := resultJSON(t)
		created(w, strings.TrimSuffix(result, "}")+`,"superseded_session_id":"`+otherID+`"}`)
	}))
	defer srv.Close()
	c, _ := client.New(srv.URL, srv.Client())
	req := request(t)
	req.SupersedeSessionID = otherID
	got, err := c.Start(context.Background(), accountID, credential, req)
	if err != nil || got.SupersededSessionID != otherID {
		t.Fatalf("supersession lost: %+v, %v", got, err)
	}
}

// A newer service may add fields anywhere in the result, and an older client
// must still start; what it knows must still be unambiguous and complete.
func TestStartResponseAdditiveFields(t *testing.T) {
	serve := func(t *testing.T, body string) (protocol.StartResult, error) {
		t.Helper()
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { created(w, body) }))
		defer srv.Close()
		c, _ := client.New(srv.URL, srv.Client())
		return c.Start(context.Background(), accountID, credential, request(t))
	}
	for name, mutate := range map[string]func(string) string{
		"top level": func(s string) string {
			return strings.Replace(s, `"protocol":`, `"policy":{"tier":"pro","limits":[1,{"deep":null}]},"hint":"x","protocol":`, 1)
		},
		"in session": func(s string) string {
			return strings.Replace(s, `"session_id":`, `"login_label":"laptop","started":{"at":"now"},"session_id":`, 1)
		},
		"in relay": func(s string) string {
			return strings.Replace(s, `"port":`, `"region":"iad","fingerprints":["SHA256:x"],"port":`, 1)
		},
		"last": func(s string) string { return strings.TrimSuffix(s, "}") + `,"zzz":{"a":[{"b":{}}]}}` },
	} {
		t.Run(name, func(t *testing.T) {
			got, err := serve(t, mutate(resultJSON(t)))
			if err != nil || got.Session.SessionID != sessionID || got.Relay.Port != 2222 || got.OperationID != operationID {
				t.Fatalf("an additive field broke the start: %+v, %v", got, err)
			}
		})
	}
	for name, mutate := range map[string]func(string) string{
		"duplicate": func(s string) string {
			return strings.Replace(s, `"protocol":"cloud_v1"`, `"protocol":"cloud_v0","protocol":"cloud_v1"`, 1)
		},
		"nested duplicate": func(s string) string {
			return strings.Replace(s, `"session_id":`, `"session_id":"`+otherID+`","session_id":`, 1)
		},
		"relay duplicate": func(s string) string { return strings.Replace(s, `"port":2222`, `"port":22,"port":2222`, 1) },
		"case alias":      func(s string) string { return strings.Replace(s, `"protocol":`, `"Protocol":`, 1) },
		"added case alias": func(s string) string {
			return strings.Replace(s, `"protocol":`, `"PROTOCOL":"cloud_v0","protocol":`, 1)
		},
		"fold alias": func(s string) string {
			return strings.Replace(s, `"session_id":`, `"ſession_id":"`+otherID+`","session_id":`, 1)
		},
		"nested case alias": func(s string) string { return strings.Replace(s, `"host":`, `"Host":"evil.example","host":`, 1) },
		"missing session":   func(s string) string { return strings.Replace(s, `"session_id":"`+sessionID+`"`, `"x":1`, 1) },
		"missing relay": func(s string) string {
			return s[:strings.Index(s, `,"relay"`)] + "}"
		},
		"missing host keys":   func(s string) string { return strings.Replace(s, `"host_keys":`, `"keys":`, 1) },
		"missing deadline":    func(s string) string { return strings.Replace(s, `"activation_deadline":`, `"deadline":`, 1) },
		"missing destination": func(s string) string { return strings.Replace(s, `"destination_id":`, `"destination":`, 1) },
		"null relay": func(s string) string {
			return s[:strings.Index(s, `"relay"`)] + `"relay":null}`
		},
		"non-UTC deadline":  func(s string) string { return strings.Replace(s, `Z"`, `+00:00"`, 1) },
		"newline in key":    func(s string) string { return strings.Replace(s, `"]}`, `\n"]}`, 1) },
		"extra padding":     func(s string) string { return strings.Replace(s, `"]}`, `=="]}`, 1) },
		"port out of range": func(s string) string { return strings.Replace(s, `"port":2222`, `"port":65536`, 1) },
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := serve(t, mutate(resultJSON(t))); !errors.Is(err, client.ErrInvalidResponse) || got.Session.SessionID != "" {
				t.Fatalf("ambiguous or incomplete result accepted: %+v, %v", got, err)
			}
		})
	}
}

// The activation deadline is checked against the moment the result arrives:
// one nanosecond before it the reservation stands, at it the reservation has
// lapsed and nothing may launch. No ceiling caps how far ahead it may be.
func TestStartDeadlineBoundary(t *testing.T) {
	startAt := func(t *testing.T, deadline func(now time.Time) time.Time, wait time.Duration) (protocol.StartResult, error) {
		t.Helper()
		var (
			got protocol.StartResult
			err error
		)
		synctest.Test(t, func(t *testing.T) {
			// In process: a bubble holds no real sockets.
			body := resultJSONAt(t, deadline(time.Now()))
			transport := roundTripper(func(r *http.Request) (*http.Response, error) {
				rec := httptest.NewRecorder()
				created(rec, body)
				return rec.Result(), nil
			})
			c, _ := client.New("https://cloud.test", &http.Client{Transport: transport})
			time.Sleep(wait)
			synctest.Wait()
			got, err = c.Start(context.Background(), accountID, credential, request(t))
		})
		return got, err
	}
	const d = 120 * time.Second
	at := func(now time.Time) time.Time { return now.Add(d) }

	if got, err := startAt(t, at, d-time.Nanosecond); err != nil || got.ActivationDeadline.IsZero() {
		t.Fatalf("a reservation 1ns before its deadline was refused: %v", err)
	}
	if got, err := startAt(t, at, d); !errors.Is(err, client.ErrReservationExpired) || got.Session.SessionID != "" {
		t.Fatalf("a reservation at its deadline was accepted: %+v, %v", got, err)
	}
	far := func(time.Time) time.Time { return time.Date(9999, 12, 31, 23, 59, 59, 999999999, time.UTC) }
	if _, err := startAt(t, far, 0); err != nil {
		t.Fatalf("a distant deadline was capped: %v", err)
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A response lost after the service committed is an unknown outcome, never a
// definitive failure; the same live invocation repeating its unchanged request
// sends the identical bytes and operation, and gets the committed result.
func TestStartLostResponseReusesOperation(t *testing.T) {
	var (
		mu     sync.Mutex
		bodies []string
		keys   []string
	)
	result := resultJSON(t)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(data))
		keys = append(keys, r.Header.Get("Idempotency-Key"))
		first := len(bodies) == 1
		mu.Unlock()
		if first {
			// Committed, then the connection dies before any response.
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			_ = conn.Close()
			return
		}
		created(w, result)
	}))
	defer srv.Close()
	c, _ := client.New(srv.URL, srv.Client())
	req := request(t)

	if _, err := c.Start(context.Background(), accountID, credential, req); !errors.Is(err, client.ErrUnavailable) {
		t.Fatalf("a lost response must be an unknown outcome: %v", err)
	}
	got, err := c.Start(context.Background(), accountID, credential, req)
	if err != nil || got.Session.SessionID != sessionID {
		t.Fatalf("the retry did not get the committed result: %+v, %v", got, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(bodies) != 2 || bodies[0] != bodies[1] || keys[0] != operationID || keys[1] != operationID {
		t.Fatalf("the retry was not the identical operation: %q, %q", bodies, keys)
	}
}

func TestStartAcceptsOnlyCreated(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, resultJSON(t))
	}))
	defer srv.Close()
	c, _ := client.New(srv.URL, srv.Client())
	got, err := c.Start(context.Background(), accountID, credential, request(t))
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusOK || got.Session.SessionID != "" {
		t.Fatalf("a 200 was taken for a reservation: %+v, %v", got, err)
	}
}

func TestClientRejectsUnsafeServiceURL(t *testing.T) {
	for _, endpoint := range []string{"http://cloud.example", "https://user:secret@cloud.example", "https://cloud.example/path", "https://cloud.example/?token=secret", "https://cloud.example/#secret", "https:///", "https://cloud.example?"} {
		if _, err := client.New(endpoint, nil); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("unsafe endpoint accepted or disclosed: %q", endpoint)
		}
	}
}

func TestStartInvalidInputNeverSendsCredentials(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(500) }))
	defer srv.Close()
	c, _ := client.New(srv.URL, srv.Client())
	invalid := request(t)
	invalid.OperationID = ""
	unnamed := request(t)
	unnamed.DestinationName = ""
	for _, tc := range []struct {
		account, token string
		req            protocol.StartRequest
	}{
		{accountID, credential, invalid}, {accountID, credential, unnamed}, {"", credential, request(t)}, {accountID, "", request(t)}, {accountID, "sentinel\nsecret", request(t)},
		{"account-1", credential, request(t)}, {" ", credential, request(t)},
		{"00000000-0000-0000-0000-000000000000", credential, request(t)},
		{"AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA", credential, request(t)},
	} {
		if _, err := c.Start(context.Background(), tc.account, tc.token, tc.req); err == nil {
			t.Fatal("accepted invalid input")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("sent invalid start")
	}
}

// Redirects, including same-origin redirects, cannot move bearer credentials or
// replay a mutation. Error bodies are untrusted and never become CLI diagnostics.
func TestStartRejectsRedirectAndRedactsFailures(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308, 400, 401, 403, 409, 410, 412, 429, 500, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path != "/v1/sessions" {
					t.Error("followed redirect")
					w.WriteHeader(500)
					return
				}
				w.Header().Set("Location", "/stolen?secret="+credential)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, `{"code":"`+credential+`","message":"`+credential+`"}`)
			}))
			defer srv.Close()
			c, _ := client.New(srv.URL, srv.Client())
			got, err := c.Start(context.Background(), accountID, credential, request(t))
			var apiErr *client.APIError
			if !errors.As(err, &apiErr) || apiErr.StatusCode != status || apiErr.Code != "" || strings.Contains(err.Error(), credential) || got.Session.SessionID != "" || calls.Load() != 1 {
				t.Fatalf("unsafe failure: %+v, %v, calls=%d", got, err, calls.Load())
			}
		})
	}
}

// A failure's code is read only when its status allows it, and a conflict's
// predecessor and login only from a conflict about a destination.
func TestStartErrorCodes(t *testing.T) {
	const loginID = "66666666-6666-4666-8666-666666666666"
	for name, tc := range map[string]struct {
		status      int
		contentType string
		body        string
		want        client.APIError
	}{
		"occupied": {409, "application/json", `{"code":"destination_occupied","current_session_id":"` + otherID + `","current_login_id":"` + loginID + `","extra":{"x":1}}`,
			client.APIError{StatusCode: 409, Code: protocol.CodeDestinationOccupied, CurrentSessionID: otherID, CurrentLoginID: loginID}},
		"different login":     {409, "application/json; charset=utf-8", `{"code":"different_login","current_session_id":"` + otherID + `"}`, client.APIError{StatusCode: 409, Code: protocol.CodeDifferentLogin, CurrentSessionID: otherID}},
		"predecessor changed": {409, "application/json", `{"code":"predecessor_changed"}`, client.APIError{StatusCode: 409, Code: protocol.CodePredecessorChanged}},
		"operation conflict":  {409, "application/json", `{"code":"operation_conflict","current_session_id":"` + otherID + `"}`, client.APIError{StatusCode: 409, Code: protocol.CodeOperationConflict}},
		"expired":             {410, "application/json", `{"code":"expired"}`, client.APIError{StatusCode: 410, Code: protocol.CodeExpired}},
		"credential":          {401, "application/json", `{"code":"invalid_credential"}`, client.APIError{StatusCode: 401, Code: protocol.CodeInvalidCredential}},
		"unavailable":         {503, "application/json", `{"code":"unavailable"}`, client.APIError{StatusCode: 503, Code: protocol.CodeUnavailable}},
		"wrong status":        {400, "application/json", `{"code":"destination_occupied","current_session_id":"` + otherID + `"}`, client.APIError{StatusCode: 400}},
		"unknown code":        {409, "application/json", `{"code":"occupied"}`, client.APIError{StatusCode: 409}},
		"bad session ID":      {409, "application/json", `{"code":"destination_occupied","current_session_id":"` + "ABCDEF00-4444-4444-8444-444444444444" + `"}`, client.APIError{StatusCode: 409}},
		"duplicate code":      {409, "application/json", `{"code":"destination_occupied","code":"different_login"}`, client.APIError{StatusCode: 409}},
		"aliased code":        {409, "application/json", `{"Code":"destination_occupied"}`, client.APIError{StatusCode: 409}},
		"not JSON":            {409, "text/plain", `{"code":"destination_occupied"}`, client.APIError{StatusCode: 409}},
		"oversized":           {409, "application/json", `{"code":"destination_occupied","pad":"` + strings.Repeat("x", 65536) + `"}`, client.APIError{StatusCode: 409}},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tc.contentType)
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			c, _ := client.New(srv.URL, srv.Client())
			_, err := c.Start(context.Background(), accountID, credential, request(t))
			var apiErr *client.APIError
			if !errors.As(err, &apiErr) || *apiErr != tc.want {
				t.Fatalf("got %+v, want %+v", apiErr, tc.want)
			}
		})
	}
}

func TestStartRejectsUnusableResponses(t *testing.T) {
	for name, mutate := range map[string]func(string) string{
		"wrong account":     func(s string) string { return strings.Replace(s, accountID, otherID, 1) },
		"wrong operation":   func(s string) string { return strings.Replace(s, operationID, otherID, 1) },
		"unsupported relay": func(s string) string { return strings.Replace(s, "cloud_v1", "cloud_v0", 1) },
		"other name":        func(s string) string { return strings.Replace(s, "owner+work", "owner+play", 1) },
		"unasked supersede": func(s string) string {
			return strings.TrimSuffix(s, "}") + `,"superseded_session_id":"` + otherID + `"}`
		},
		"relay with port":    func(s string) string { return strings.Replace(s, `"relay.example"`, `"relay.example:22"`, 1) },
		"relay URI":          func(s string) string { return strings.Replace(s, `"relay.example"`, `"ssh://relay.example"`, 1) },
		"relay zero port":    func(s string) string { return strings.Replace(s, `"port":2222`, `"port":0`, 1) },
		"no host keys":       func(s string) string { return s[:strings.Index(s, `"host_keys"`)] + `"host_keys":[]}}` },
		"duplicate host key": func(s string) string { k := relayKey(t); return strings.Replace(s, `"`+k+`"`, `"`+k+`","`+k+`"`, 1) },
		"null":               func(string) string { return "null" },
		"trailing":           func(s string) string { return s + `{}` },
		"oversized":          func(s string) string { return s + strings.Repeat(" ", 65536) },
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				created(w, mutate(resultJSON(t)))
			}))
			defer srv.Close()
			c, _ := client.New(srv.URL, srv.Client())
			got, err := c.Start(context.Background(), accountID, credential, request(t))
			if !errors.Is(err, client.ErrInvalidResponse) || strings.Contains(err.Error(), credential) || got.Session.SessionID != "" {
				t.Fatalf("unsafe response: %+v, %v", got, err)
			}
		})
	}
}

func TestStartContextAndTransportFailures(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("cancelled request reached server") }))
	c, _ := client.New(srv.URL, srv.Client())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.Start(ctx, accountID, credential, request(t)); !errors.Is(err, context.Canceled) {
		t.Fatalf("lost cancellation: %v", err)
	}
	srv.Close()
	if _, err := c.Start(context.Background(), accountID, credential, request(t)); !errors.Is(err, client.ErrUnavailable) {
		t.Fatalf("lost transport failure: %v", err)
	}
}
