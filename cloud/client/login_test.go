package client_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/owenthereal/upterm/cloud/client"
	"github.com/owenthereal/upterm/cloud/protocol"
)

const (
	loginID    = "66666666-6666-4666-8666-666666666666"
	pollSecret = "utc1_sentinel-poll-secret"
)

type seen struct{ method, uri, auth, contentType, body string }

// loginServer answers every request with status and body, and records what
// it was sent.
func loginServer(t *testing.T, status int, body func(origin string) string) (*httptest.Server, func() []seen) {
	t.Helper()
	var mu sync.Mutex
	var requests []seen
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		mu.Lock()
		requests = append(requests, seen{r.Method, r.URL.RequestURI(), r.Header.Get("Authorization"), r.Header.Get("Content-Type"), string(data)})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Location", "/stolen?secret="+pollSecret)
		w.WriteHeader(status)
		if body != nil {
			_, _ = io.WriteString(w, body(srv.URL))
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() []seen {
		mu.Lock()
		defer mu.Unlock()
		return append([]seen(nil), requests...)
	}
}

func newClient(t *testing.T, srv *httptest.Server) *client.Client {
	t.Helper()
	c, err := client.New(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// object is a JSON object's members in order: name, then raw value.
type object [][2]string

// without renders the object with the named member left out.
func (o object) without(name string) string {
	var members []string
	for _, m := range o {
		if m[0] != name {
			members = append(members, fmt.Sprintf("%q:%s", m[0], m[1]))
		}
	}
	return "{" + strings.Join(members, ",") + "}"
}

func challengeObject(origin string) object {
	return object{
		{"verification_url", fmt.Sprintf("%q", origin+"/activate")},
		{"user_code", `"ABCD2345"`},
		{"poll_secret", fmt.Sprintf("%q", pollSecret)},
		{"expires_at", fmt.Sprintf("%q", time.Now().Add(10*time.Minute).UTC().Format(time.RFC3339Nano))},
		{"poll_interval_seconds", "5"},
	}
}

func approvedObject() object {
	return object{
		{"status", `"approved"`},
		{"account_id", fmt.Sprintf("%q", accountID)},
		{"username", `"owner"`},
		{"login_id", fmt.Sprintf("%q", loginID)},
		{"credential_expires_at", fmt.Sprintf("%q", time.Now().Add(30*24*time.Hour).UTC().Format(time.RFC3339Nano))},
	}
}

func challengeJSON(origin string) string { return challengeObject(origin).without("") }

func approvedJSON(string) string { return approvedObject().without("") }

func pendingJSON(string) string { return `{"status":"pending"}` }

// Unknown fields carry nested copies of known names; none of them may count.
const additive = `"extra":{"status":"approved","user_code":"x","nested":[{"Status":1,"account_id":null}]},"future":[1,"two",{"three":3}],`

func addFields(body func(string) string) func(string) string {
	return func(origin string) string { return strings.Replace(body(origin), "{", "{"+additive, 1) + "\n" }
}

func TestBeginLoginSendsOnlyTheLabel(t *testing.T) {
	srv, requests := loginServer(t, http.StatusCreated, challengeJSON)
	got, err := newClient(t, srv).BeginLogin(context.Background(), protocol.LoginRequest{Label: "laptop"})
	if err != nil {
		t.Fatal(err)
	}
	if got.VerificationURL != srv.URL+"/activate" || got.UserCode != "ABCD2345" || got.PollSecret != pollSecret || got.PollIntervalSeconds != 5 || time.Until(got.ExpiresAt) < 9*time.Minute || got.ExpiresAt.Location() != time.UTC {
		t.Fatalf("wrong challenge: %+v", got)
	}
	r := requests()
	if len(r) != 1 || r[0] != (seen{"POST", "/v1/logins", "", "application/json", `{"label":"laptop"}`}) {
		t.Fatalf("wrong begin request: %+v", r)
	}
}

// The poll secret is the login's future bearer, so it only ever travels in
// the Authorization header.
func TestPollLoginSendsTheSecretOnlyAsBearer(t *testing.T) {
	srv, requests := loginServer(t, http.StatusOK, pendingJSON)
	got, err := newClient(t, srv).PollLogin(context.Background(), pollSecret)
	if err != nil || got != (protocol.LoginStatus{Status: protocol.LoginPending}) {
		t.Fatalf("pending: %+v, %v", got, err)
	}
	r := requests()
	if len(r) != 1 || r[0] != (seen{"POST", "/v1/logins/poll", "Bearer " + pollSecret, "application/json", `{}`}) {
		t.Fatalf("wrong poll request: %+v", r)
	}

	srv, _ = loginServer(t, http.StatusOK, approvedJSON)
	got, err = newClient(t, srv).PollLogin(context.Background(), pollSecret)
	if err != nil || got.Status != protocol.LoginApproved || got.AccountID != accountID || got.Username != "owner" || got.LoginID != loginID || time.Until(got.CredentialExpiresAt) < 29*24*time.Hour {
		t.Fatalf("approved: %+v, %v", got, err)
	}
}

func TestLogoutSendsTheBearerAndNeedsNoContent(t *testing.T) {
	srv, requests := loginServer(t, http.StatusNoContent, nil)
	if err := newClient(t, srv).Logout(context.Background(), pollSecret); err != nil {
		t.Fatal(err)
	}
	r := requests()
	if len(r) != 1 || r[0] != (seen{"POST", "/v1/logout", "Bearer " + pollSecret, "application/json", `{}`}) {
		t.Fatalf("wrong logout request: %+v", r)
	}
	// Only 204 confirms the revocation.
	srv, _ = loginServer(t, http.StatusOK, func(string) string { return `{}` })
	var apiErr *client.APIError
	if err := newClient(t, srv).Logout(context.Background(), pollSecret); !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusOK {
		t.Fatalf("a 200 confirmed logout: %v", err)
	}
}

// Responses are a superset: fields a newer service adds, at any depth, are
// ignored, and never mistaken for the fields this client knows.
func TestLoginResponsesIgnoreUnknownFields(t *testing.T) {
	srv, _ := loginServer(t, http.StatusCreated, addFields(challengeJSON))
	if got, err := newClient(t, srv).BeginLogin(context.Background(), protocol.LoginRequest{Label: "laptop"}); err != nil || got.UserCode != "ABCD2345" || got.PollSecret != pollSecret {
		t.Fatalf("challenge with additive fields: %+v, %v", got, err)
	}
	srv, _ = loginServer(t, http.StatusOK, addFields(pendingJSON))
	if got, err := newClient(t, srv).PollLogin(context.Background(), pollSecret); err != nil || got != (protocol.LoginStatus{Status: protocol.LoginPending}) {
		t.Fatalf("pending with additive fields: %+v, %v", got, err)
	}
	srv, _ = loginServer(t, http.StatusOK, addFields(approvedJSON))
	if got, err := newClient(t, srv).PollLogin(context.Background(), pollSecret); err != nil || got.Status != protocol.LoginApproved || got.LoginID != loginID {
		t.Fatalf("approved with additive fields: %+v, %v", got, err)
	}
}

func TestLoginResponsesRejectAmbiguousOrInvalidFields(t *testing.T) {
	replace := func(body func(string) string, old, new string) func(string) string {
		return func(origin string) string { return strings.Replace(body(origin), old, new, 1) }
	}
	dropChallenge := func(name string) func(string) string {
		return func(origin string) string { return challengeObject(origin).without(name) }
	}
	dropApproved := func(name string) func(string) string {
		return func(string) string { return approvedObject().without(name) }
	}
	challenges := map[string]func(string) string{
		"duplicate code":       replace(challengeJSON, `"user_code":`, `"user_code":"ZZZZ2345","user_code":`),
		"case alias":           replace(challengeJSON, `"user_code":`, `"User_Code":`),
		"duplicate by alias":   replace(challengeJSON, `"poll_secret":`, `"Poll_Secret":"utc1_other","poll_secret":`),
		"missing url":          dropChallenge("verification_url"),
		"missing code":         dropChallenge("user_code"),
		"missing secret":       dropChallenge("poll_secret"),
		"missing expiry":       dropChallenge("expires_at"),
		"missing interval":     dropChallenge("poll_interval_seconds"),
		"http url":             replace(challengeJSON, `"https://`, `"http://`),
		"code in url":          replace(challengeJSON, `/activate"`, `/activate?code=ABCD2345"`),
		"other origin":         func(string) string { return challengeJSON("https://evil.example") },
		"display code":         replace(challengeJSON, `"ABCD2345"`, `"ABCD-2345"`),
		"unprefixed secret":    replace(challengeJSON, `"utc1_`, `"`),
		"offset expiry":        replace(challengeJSON, `Z","poll`, `+00:00","poll`),
		"null interval":        replace(challengeJSON, `"poll_interval_seconds":5`, `"poll_interval_seconds":null`),
		"zero interval":        replace(challengeJSON, `"poll_interval_seconds":5`, `"poll_interval_seconds":0`),
		"negative interval":    replace(challengeJSON, `"poll_interval_seconds":5`, `"poll_interval_seconds":-5`),
		"fractional interval":  replace(challengeJSON, `"poll_interval_seconds":5`, `"poll_interval_seconds":5.5`),
		"string interval":      replace(challengeJSON, `"poll_interval_seconds":5`, `"poll_interval_seconds":"5"`),
		"null":                 func(string) string { return "null" },
		"array":                func(string) string { return "[]" },
		"trailing":             func(origin string) string { return challengeJSON(origin) + "{}" },
		"oversized":            func(origin string) string { return challengeJSON(origin) + strings.Repeat(" ", 65536) },
		"oversized additions":  replace(challengeJSON, "{", `{"extra":"`+strings.Repeat("x", 65536)+`",`),
		"truncated":            func(origin string) string { s := challengeJSON(origin); return s[:len(s)-1] },
		"invalid nested extra": replace(challengeJSON, "{", `{"extra":{"a":},`),
	}
	for name, body := range challenges {
		t.Run("challenge/"+name, func(t *testing.T) {
			srv, _ := loginServer(t, http.StatusCreated, body)
			got, err := newClient(t, srv).BeginLogin(context.Background(), protocol.LoginRequest{Label: "laptop"})
			if !errors.Is(err, client.ErrInvalidResponse) || strings.Contains(err.Error(), pollSecret) || got != (protocol.LoginChallenge{}) {
				t.Fatalf("unsafe challenge accepted: %+v, %v", got, err)
			}
		})
	}
	statuses := map[string]func(string) string{
		"pending identity":   replace(pendingJSON, `"pending"`, `"pending","account_id":"`+accountID+`"`),
		"unknown status":     replace(pendingJSON, `"pending"`, `"denied"`),
		"duplicate status":   replace(pendingJSON, `"status":`, `"status":"approved","status":`),
		"case alias":         replace(pendingJSON, `"status":`, `"Status":`),
		"missing account":    dropApproved("account_id"),
		"missing username":   dropApproved("username"),
		"missing login":      dropApproved("login_id"),
		"missing expiry":     dropApproved("credential_expires_at"),
		"bad account":        replace(approvedJSON, accountID, "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"),
		"nested duplicate":   replace(approvedJSON, `"login_id":`, `"login_id":"`+accountID+`","login_id":`),
		"offset expiry":      replace(approvedJSON, `Z"}`, `-07:00"}`),
		"noncanonical owner": replace(approvedJSON, `"owner"`, `"OWNER"`),
	}
	for name, body := range statuses {
		t.Run("status/"+name, func(t *testing.T) {
			srv, _ := loginServer(t, http.StatusOK, body)
			got, err := newClient(t, srv).PollLogin(context.Background(), pollSecret)
			if !errors.Is(err, client.ErrInvalidResponse) || strings.Contains(err.Error(), pollSecret) || got != (protocol.LoginStatus{}) {
				t.Fatalf("unsafe status accepted: %+v, %v", got, err)
			}
		})
	}
	t.Run("content type", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, pendingJSON(""))
		}))
		defer srv.Close()
		if _, err := newClient(t, srv).PollLogin(context.Background(), pollSecret); !errors.Is(err, client.ErrInvalidResponse) {
			t.Fatalf("non-JSON accepted: %v", err)
		}
	})
}

// A failure is its status only: redirects are not followed, so the bearer
// never moves, and the body is never reflected.
func TestLoginFailuresAreTheirStatusOnly(t *testing.T) {
	for _, status := range []int{301, 307, 308, 400, 401, 403, 410, 429, 500, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			echo := func(string) string { return `{"code":"` + pollSecret + `"}` }
			srv, requests := loginServer(t, status, echo)
			c := newClient(t, srv)
			_, beginErr := c.BeginLogin(context.Background(), protocol.LoginRequest{Label: "laptop"})
			_, pollErr := c.PollLogin(context.Background(), pollSecret)
			logoutErr := c.Logout(context.Background(), pollSecret)
			for _, err := range []error{beginErr, pollErr, logoutErr} {
				var apiErr *client.APIError
				if !errors.As(err, &apiErr) || apiErr.StatusCode != status || strings.Contains(err.Error(), pollSecret) {
					t.Fatalf("unsafe failure: %v", err)
				}
			}
			if r := requests(); len(r) != 3 {
				t.Fatalf("followed a redirect or retried: %+v", r)
			}
		})
	}
}

func TestLoginTransportFailuresAreUnavailable(t *testing.T) {
	srv, _ := loginServer(t, http.StatusOK, pendingJSON)
	c := newClient(t, srv)
	srv.Close()
	if _, err := c.BeginLogin(context.Background(), protocol.LoginRequest{Label: "laptop"}); !errors.Is(err, client.ErrUnavailable) {
		t.Fatalf("begin: %v", err)
	}
	if _, err := c.PollLogin(context.Background(), pollSecret); !errors.Is(err, client.ErrUnavailable) {
		t.Fatalf("poll: %v", err)
	}
	if err := c.Logout(context.Background(), pollSecret); !errors.Is(err, client.ErrUnavailable) {
		t.Fatalf("logout: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.Logout(ctx, pollSecret); !errors.Is(err, context.Canceled) {
		t.Fatalf("lost cancellation: %v", err)
	}
}

func TestLoginInvalidInputSendsNothing(t *testing.T) {
	srv, requests := loginServer(t, http.StatusOK, pendingJSON)
	c := newClient(t, srv)
	for _, label := range []string{"", strings.Repeat("x", 65), "laptop\x1b[2J", "\xff"} {
		if _, err := c.BeginLogin(context.Background(), protocol.LoginRequest{Label: label}); !errors.Is(err, client.ErrInvalidRequest) {
			t.Errorf("label %q: %v", label, err)
		}
	}
	for _, secret := range []string{"", "utc1_", "sentinel-poll-secret", "utc1_a b", "utc1_a\nb"} {
		if _, err := c.PollLogin(context.Background(), secret); !errors.Is(err, client.ErrInvalidRequest) {
			t.Errorf("poll secret %q: %v", secret, err)
		}
		if err := c.Logout(context.Background(), secret); !errors.Is(err, client.ErrInvalidRequest) {
			t.Errorf("credential %q: %v", secret, err)
		}
	}
	if r := requests(); len(r) != 0 {
		t.Fatalf("sent invalid input: %+v", r)
	}
}
