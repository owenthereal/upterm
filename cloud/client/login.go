package client

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/owenthereal/upterm/cloud/protocol"
)

// BeginLogin asks the service for a login challenge, sending no credential.
// The challenge's poll secret becomes the login's bearer once approved.
func (c *Client) BeginLogin(ctx context.Context, req protocol.LoginRequest) (protocol.LoginChallenge, error) {
	if c == nil || c.http == nil || req.Validate() != nil {
		return protocol.LoginChallenge{}, ErrInvalidRequest
	}
	body, err := json.Marshal(req)
	if err != nil {
		return protocol.LoginChallenge{}, ErrInvalidRequest
	}
	data, err := c.post(ctx, "/v1/logins", "", nil, body, http.StatusCreated)
	if err != nil {
		return protocol.LoginChallenge{}, err
	}
	var challenge protocol.LoginChallenge
	if json.Unmarshal(data, &challenge) != nil || challenge.Validate(c.origin) != nil {
		return protocol.LoginChallenge{}, ErrInvalidResponse
	}
	return challenge, nil
}

// PollLogin asks whether the login was approved. Repeating a poll is safe: it
// never creates a login, and an approved one reads the same identity each
// time. An expired (410), denied (403) or too early (429) poll is an
// *APIError, as is a credential no longer accepted after approval (401).
func (c *Client) PollLogin(ctx context.Context, pollSecret string) (protocol.LoginStatus, error) {
	if c == nil || c.http == nil || !protocol.ValidPollSecret(pollSecret) {
		return protocol.LoginStatus{}, ErrInvalidRequest
	}
	data, err := c.post(ctx, "/v1/logins/poll", pollSecret, nil, []byte("{}"), http.StatusOK)
	if err != nil {
		return protocol.LoginStatus{}, err
	}
	var status protocol.LoginStatus
	if json.Unmarshal(data, &status) != nil || status.Validate() != nil {
		return protocol.LoginStatus{}, ErrInvalidResponse
	}
	return status, nil
}

// Logout asks the service to stop accepting credential. Only a nil error,
// the service's 204, confirms it; after any other outcome the credential may
// still work. Sessions it started are left running.
func (c *Client) Logout(ctx context.Context, credential string) error {
	if c == nil || c.http == nil || !protocol.ValidPollSecret(credential) {
		return ErrInvalidRequest
	}
	_, err := c.post(ctx, "/v1/logout", credential, nil, []byte("{}"), http.StatusNoContent)
	return err
}
