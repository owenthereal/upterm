// Package client implements the public Upterm Cloud HTTPS client, without
// provider or database dependencies. Only the Upterm Cloud commands use it;
// hosting an anonymous session never does.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"slices"
	"time"

	"github.com/owenthereal/upterm/cloud/protocol"
)

var (
	ErrInvalidService  = protocol.ErrInvalidServiceURL
	ErrInvalidRequest  = errors.New("invalid Upterm Cloud request or credential")
	ErrInvalidResponse = errors.New("invalid Upterm Cloud response; operation outcome unknown")
	ErrUnavailable     = errors.New("Upterm Cloud unavailable; operation outcome unknown") //nolint:staticcheck // ST1005: Upterm Cloud is the product name in established user-visible wording.
	// ErrReservationExpired is protocol.ErrReservationExpired: a start result
	// that arrived past its activation deadline.
	ErrReservationExpired = protocol.ErrReservationExpired
)

// APIError exposes the HTTP status, and the service's error code when it
// sent one its status allows, without reflecting a server's body, headers, or
// URL into diagnostics. A failure response is not proof that a mutation did not
// commit.
type APIError struct {
	StatusCode int
	// Code is one of protocol's Code constants, or empty when the body named
	// none that the status allows.
	Code string
	// CurrentSessionID and CurrentLoginID identify the session a start
	// conflicted with and the login that started it. Only a conflict about a
	// session address of the caller's own account carries them, and either may
	// still be empty.
	CurrentSessionID string
	CurrentLoginID   string
}

func (e *APIError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("Upterm Cloud returned HTTP %d (%s)", e.StatusCode, e.Code)
	}
	return fmt.Sprintf("Upterm Cloud returned HTTP %d", e.StatusCode)
}

// maxBody bounds every request and response body.
const maxBody = 64 * 1024

// Client holds only service configuration. Account credentials are supplied per
// call and are never retained or copied into reservation metadata.
type Client struct {
	origin string
	http   *http.Client
}

// New accepts an HTTPS origin. A supplied client configures trusted transport
// behavior (for example, a local test CA); its value is copied. Redirects, cookies
// and unbounded request durations are disabled regardless of caller defaults.
func New(serviceURL string, httpClient *http.Client) (*Client, error) {
	origin, err := protocol.CanonicalServiceURL(serviceURL)
	if err != nil {
		return nil, ErrInvalidService
	}
	var transport http.Client
	if httpClient != nil {
		transport = *httpClient
	}
	transport.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	transport.Jar = nil
	if transport.Timeout <= 0 || transport.Timeout > 15*time.Second {
		transport.Timeout = 15 * time.Second
	}
	return &Client{origin: origin, http: &transport}, nil
}

// Start reserves a Cloud session for one host run. It neither launches a host
// nor grants access, never falls back to anonymous hosting, follows no
// redirect and never retries. Only a 201 is a reservation. After an uncertain
// outcome (ErrUnavailable, ErrInvalidResponse, a cancellation) the same live
// invocation may send the identical request again, with its operation ID and
// run key, and receives the committed result; a new invocation starts a new
// operation instead. ErrReservationExpired is a result that arrived already
// past its activation deadline, under which nothing may launch. accountID is
// from the selected authenticated CLI login, not a human handle.
func (c *Client) Start(ctx context.Context, accountID, credential string, request protocol.StartRequest) (protocol.StartResult, error) {
	if c == nil || c.http == nil || !validCredential(credential) || request.Validate(accountID) != nil {
		return protocol.StartResult{}, ErrInvalidRequest
	}
	request.SessionName, _ = protocol.NormalizeSessionName(request.SessionName)
	body, err := json.Marshal(request)
	if err != nil {
		return protocol.StartResult{}, ErrInvalidRequest
	}
	data, err := c.post(ctx, "/v1/sessions", credential, http.Header{"Idempotency-Key": {request.OperationID}}, body, http.StatusCreated)
	if err != nil {
		return protocol.StartResult{}, err
	}
	var result protocol.StartResult
	if json.Unmarshal(data, &result) != nil {
		return protocol.StartResult{}, ErrInvalidResponse
	}
	switch err := result.Validate(request, accountID, time.Now()); {
	case errors.Is(err, protocol.ErrReservationExpired):
		return protocol.StartResult{}, ErrReservationExpired
	case err != nil:
		return protocol.StartResult{}, ErrInvalidResponse
	}
	return result, nil
}

// post sends body to path as one JSON POST, with credential as its bearer
// when there is one, and returns the response body when the status is one of
// want. It never follows a redirect or retries. A 204 has no body; any other
// wanted status must carry bounded JSON.
func (c *Client) post(ctx context.Context, path, credential string, header http.Header, body []byte, want ...int) ([]byte, error) {
	if len(body) > maxBody {
		return nil, ErrInvalidRequest
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.origin+path, bytes.NewReader(body))
	if err != nil {
		return nil, ErrInvalidRequest
	}
	// Prevent net/http from replaying this body on a failed reused connection.
	req.GetBody = nil
	for name, values := range header {
		req.Header[name] = values
	}
	if credential != "" {
		req.Header.Set("Authorization", "Bearer "+credential)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	return c.do(ctx, req, want...)
}

// get sends one bodyless GET and accepts only a bounded JSON 200 response.
func (c *Client) get(ctx context.Context, path, credential string) ([]byte, error) {
	// A non-rewindable empty reader prevents net/http from replaying a GET
	// on a failed reused connection. Its empty-body probe sends no body or
	// transfer encoding; nil and http.NoBody would both permit replay.
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.origin+path, io.NopCloser(bytes.NewReader(nil)))
	if err != nil {
		return nil, ErrInvalidRequest
	}
	if credential != "" {
		req.Header.Set("Authorization", "Bearer "+credential)
	}
	req.Header.Set("Accept", "application/json")
	return c.do(ctx, req, http.StatusOK)
}

// do shares status, size and media-type checks between reads and mutations.
func (c *Client) do(ctx context.Context, req *http.Request, want ...int) ([]byte, error) {
	response, err := c.http.Do(req)
	if err != nil {
		return nil, transportError(ctx)
	}
	defer func() { _ = response.Body.Close() }()
	if !slices.Contains(want, response.StatusCode) {
		return nil, apiError(response)
	}
	if response.StatusCode == http.StatusNoContent {
		return nil, nil
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return nil, ErrInvalidResponse
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxBody+1))
	if err != nil {
		return nil, transportError(ctx)
	}
	if len(data) > maxBody {
		return nil, ErrInvalidResponse
	}
	return data, nil
}

// apiError reads response's error code, and for a start conflict the session
// and login it names, from a bounded JSON body. A body that is not that, or
// whose code the status does not allow, contributes nothing: the status alone
// is the answer.
func apiError(response *http.Response) *APIError {
	e := &APIError{StatusCode: response.StatusCode}
	if mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		return e
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxBody+1))
	if err != nil || len(data) > maxBody {
		return e
	}
	var wire struct {
		Code             string `json:"code"`
		CurrentSessionID string `json:"current_session_id"`
		CurrentLoginID   string `json:"current_login_id"`
	}
	present, err := protocol.DecodeFields(data, &wire, []string{"code", "current_session_id", "current_login_id"}, true)
	if err != nil || !present["code"] || !protocol.ErrorCodeFor(e.StatusCode, wire.Code) {
		return e
	}
	for _, id := range []string{wire.CurrentSessionID, wire.CurrentLoginID} {
		if id != "" && !protocol.ValidUUID(id) {
			return e
		}
	}
	e.Code = wire.Code
	switch wire.Code {
	case protocol.CodeAddressOccupied, protocol.CodeDifferentLogin, protocol.CodePredecessorChanged:
		e.CurrentSessionID, e.CurrentLoginID = wire.CurrentSessionID, wire.CurrentLoginID
	}
	return e
}

// transportError is a request that got no complete response: the caller's
// cancellation when that is why, or else an unknown outcome.
func transportError(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return ErrUnavailable
}

func validCredential(s string) bool {
	if len(s) == 0 || len(s) > 4096 {
		return false
	}
	for _, c := range []byte(s) {
		if c < '!' || c > '~' {
			return false
		}
	}
	return true
}
