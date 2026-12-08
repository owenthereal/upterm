package client

import (
	"context"
	"encoding/json"
	"net/url"

	"github.com/owenthereal/upterm/cloud/protocol"
)

// LoginInfo reads the login credential belongs to. A credential the
// service no longer accepts is an *APIError with status 401.
func (c *Client) LoginInfo(ctx context.Context, credential string) (protocol.LoginInfo, error) {
	if c == nil || c.http == nil || !validCredential(credential) {
		return protocol.LoginInfo{}, ErrInvalidRequest
	}
	data, err := c.get(ctx, protocol.LoginPath, credential)
	if err != nil {
		return protocol.LoginInfo{}, err
	}
	var info protocol.LoginInfo
	if json.Unmarshal(data, &info) != nil || info.Validate() != nil {
		return protocol.LoginInfo{}, ErrInvalidResponse
	}
	return info, nil
}

// Sessions reads one page of the sessions of username's account: the
// first when after is "", else the page after that cursor.
func (c *Client) Sessions(ctx context.Context, credential, username, after string) (protocol.SessionList, error) {
	if c == nil || c.http == nil || !validCredential(credential) || after != "" && !protocol.ValidUUID(after) {
		return protocol.SessionList{}, ErrInvalidRequest
	}
	if name, err := protocol.NormalizeUsername(username); err != nil || name != username {
		return protocol.SessionList{}, ErrInvalidRequest
	}
	path := protocol.SessionsPath
	if after != "" {
		path += "?" + url.Values{"after": {after}}.Encode()
	}
	data, err := c.get(ctx, path, credential)
	if err != nil {
		return protocol.SessionList{}, err
	}
	var list protocol.SessionList
	if json.Unmarshal(data, &list) != nil || list.Validate(username) != nil {
		return protocol.SessionList{}, ErrInvalidResponse
	}
	return list, nil
}

// RelayKeys reads the relay host keys the service publishes now, with a
// nonce of its own, and sends no credential.
func (c *Client) RelayKeys(ctx context.Context) (protocol.RelayKeyManifest, error) {
	if c == nil || c.http == nil {
		return protocol.RelayKeyManifest{}, ErrInvalidRequest
	}
	nonce, err := protocol.NewManifestNonce()
	if err != nil {
		return protocol.RelayKeyManifest{}, ErrUnavailable
	}
	data, err := c.get(ctx, protocol.RelayKeysPath+"?"+url.Values{"nonce": {nonce}}.Encode(), "")
	if err != nil {
		return protocol.RelayKeyManifest{}, err
	}
	var manifest protocol.RelayKeyManifest
	if json.Unmarshal(data, &manifest) != nil || manifest.Validate(nonce) != nil {
		return protocol.RelayKeyManifest{}, ErrInvalidResponse
	}
	return manifest, nil
}
