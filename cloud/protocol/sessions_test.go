package protocol_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/owenthereal/upterm/cloud/protocol"
	"github.com/stretchr/testify/require"
)

func validateForOwner(l protocol.SessionList) error { return l.Validate("owner") }

func cloneList(l protocol.SessionList) protocol.SessionList {
	l.Sessions = append([]protocol.SessionSummary(nil), l.Sessions...)
	return l
}

func TestSessionListWire(t *testing.T) {
	require.Equal(t, "/v1/sessions", protocol.SessionsPath)
	require.Less(t, protocol.MaxSessionListBytes, 64<<10)

	last := roundTrip(t, "session_list", validateForOwner)
	require.Equal(t, protocol.RelayAddress{Host: "relay.example", Port: 22}, last.Relay)
	require.Empty(t, last.Next)
	require.Equal(t, []protocol.SessionSummary{{SessionID: sessionID, CanonicalAddress: "owner+work", CommandLabel: "sh", Phase: "ready", LoginID: goldenLoginID, LoginLabel: "laptop"}}, last.Sessions)

	page := roundTrip(t, "session_list_next", validateForOwner)
	require.Equal(t, sessionID, page.Next)
	require.Len(t, page.Sessions, 1)
	require.Equal(t, "starting", page.Sessions[0].Phase)

	// A list answered to one owner is no other's.
	require.Error(t, last.Validate("other"))
	require.Error(t, last.Validate("Owner"))
	require.Error(t, last.Validate(""))

	// An empty page is a valid answer.
	empty := protocol.SessionList{Relay: last.Relay, Sessions: []protocol.SessionSummary{}}
	require.NoError(t, empty.Validate("owner"))
	again, err := json.Marshal(empty)
	require.NoError(t, err)
	require.Equal(t, `{"relay":{"host":"relay.example","port":22},"sessions":[]}`, string(again))

	ok := last.Relay
	require.Error(t, protocol.SessionList{Relay: ok, Next: "not-a-uuid"}.Validate("owner"))
	require.Error(t, protocol.SessionList{Relay: ok, Sessions: []protocol.SessionSummary{{SessionID: sessionID, CanonicalAddress: "other+work", CommandLabel: "sh", Phase: "ready", LoginID: goldenLoginID, LoginLabel: "laptop"}}}.Validate("owner"))
	require.Error(t, protocol.SessionList{Relay: protocol.RelayAddress{Host: "Relay.Example", Port: 22}}.Validate("owner"))

	for name, change := range map[string]func(*protocol.SessionList){
		"no relay":            func(l *protocol.SessionList) { l.Relay = protocol.RelayAddress{} },
		"relay port":          func(l *protocol.SessionList) { l.Relay.Port = 0 },
		"relay host port":     func(l *protocol.SessionList) { l.Relay.Host = "relay.example:22" },
		"relay host dot":      func(l *protocol.SessionList) { l.Relay.Host = "relay.example." },
		"uppercase next":      func(l *protocol.SessionList) { l.Next = "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA" },
		"zero next":           func(l *protocol.SessionList) { l.Next = "00000000-0000-0000-0000-000000000000" },
		"session id":          func(l *protocol.SessionList) { l.Sessions[0].SessionID = "work" },
		"no session id":       func(l *protocol.SessionList) { l.Sessions[0].SessionID = "" },
		"login id":            func(l *protocol.SessionList) { l.Sessions[0].LoginID = "laptop" },
		"uppercase login id":  func(l *protocol.SessionList) { l.Sessions[0].LoginID = "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA" },
		"other owner":         func(l *protocol.SessionList) { l.Sessions[0].CanonicalAddress = "other+work" },
		"owner case":          func(l *protocol.SessionList) { l.Sessions[0].CanonicalAddress = "Owner+work" },
		"name case":           func(l *protocol.SessionList) { l.Sessions[0].CanonicalAddress = "owner+Work" },
		"no name":             func(l *protocol.SessionList) { l.Sessions[0].CanonicalAddress = "owner+" },
		"anonymous address":   func(l *protocol.SessionList) { l.Sessions[0].CanonicalAddress = "owner" },
		"two pluses":          func(l *protocol.SessionList) { l.Sessions[0].CanonicalAddress = "owner+work+x" },
		"bad name":            func(l *protocol.SessionList) { l.Sessions[0].CanonicalAddress = "owner+wo rk" },
		"no address":          func(l *protocol.SessionList) { l.Sessions[0].CanonicalAddress = "" },
		"unknown phase":       func(l *protocol.SessionList) { l.Sessions[0].Phase = "running" },
		"cased phase":         func(l *protocol.SessionList) { l.Sessions[0].Phase = "Ready" },
		"no phase":            func(l *protocol.SessionList) { l.Sessions[0].Phase = "" },
		"no command":          func(l *protocol.SessionList) { l.Sessions[0].CommandLabel = "" },
		"long command":        func(l *protocol.SessionList) { l.Sessions[0].CommandLabel = strings.Repeat("x", 129) },
		"command escape":      func(l *protocol.SessionList) { l.Sessions[0].CommandLabel = "sh\x1b[2J" },
		"no login label":      func(l *protocol.SessionList) { l.Sessions[0].LoginLabel = "" },
		"long login label":    func(l *protocol.SessionList) { l.Sessions[0].LoginLabel = strings.Repeat("x", 65) },
		"login label newline": func(l *protocol.SessionList) { l.Sessions[0].LoginLabel = "lap\ntop" },
		"bad utf8":            func(l *protocol.SessionList) { l.Sessions[0].LoginLabel = "\xff" },
	} {
		t.Run(name, func(t *testing.T) {
			got := cloneList(page)
			change(&got)
			require.Error(t, got.Validate("owner"))
		})
	}
	// The labels' bounds are inclusive.
	longest := cloneList(page)
	longest.Sessions[0].CommandLabel, longest.Sessions[0].LoginLabel = strings.Repeat("x", 128), strings.Repeat("x", 64)
	require.NoError(t, longest.Validate("owner"))

	body := golden(t, "session_list_next")
	for name, bad := range map[string][]byte{
		"missing_relay":         withoutField(body, "relay"),
		"missing_sessions":      withoutField(body, "sessions"),
		"empty_next":            replaceOnce(t, body, `"next":"`+sessionID+`"`, `"next":""`),
		"null_relay":            editJSON(t, body, func(f map[string]json.RawMessage) { f["relay"] = json.RawMessage(`null`) }),
		"relay_without_port":    replaceOnce(t, body, `{"host":"relay.example","port":22}`, `{"host":"relay.example"}`),
		"relay_without_host":    replaceOnce(t, body, `{"host":"relay.example","port":22}`, `{"port":22}`),
		"relay_repeated_host":   replaceOnce(t, body, `{"host":"relay.example",`, `{"host":"relay.example","host":"relay.example",`),
		"relay_string_port":     replaceOnce(t, body, `"port":22`, `"port":"22"`),
		"relay_large_port":      replaceOnce(t, body, `"port":22`, `"port":65536`),
		"repeated_next":         replaceOnce(t, body, `"next":"`, `"next":"`+sessionID+`","next":"`),
		"miscased_field":        replaceOnce(t, body, `"sessions":`, `"Sessions":`),
		"summary_missing_phase": replaceOnce(t, body, `,"phase":"starting"`, ``),
		"summary_missing_login": replaceOnce(t, body, `,"login_id":"`+goldenLoginID+`"`, ``),
		"summary_repeated":      replaceOnce(t, body, `{"session_id":"`, `{"session_id":"`+sessionID+`","session_id":"`),
		"summary_miscased":      replaceOnce(t, body, `"command_label":`, `"Command_Label":`),
		"summary_not_an_object": editJSON(t, body, func(f map[string]json.RawMessage) { f["sessions"] = json.RawMessage(`["x"]`) }),
		"sessions_not_an_array": editJSON(t, body, func(f map[string]json.RawMessage) { f["sessions"] = json.RawMessage(`{}`) }),
		"not_an_object":         []byte(`[]`),
	} {
		t.Run("wire/"+name, func(t *testing.T) {
			require.True(t, json.Valid(bad), "the variant is not JSON: %s", bad)
			var l protocol.SessionList
			if err := json.Unmarshal(bad, &l); err == nil {
				require.Error(t, l.Validate("owner"), "accepted: %+v", l)
			}
		})
	}

	// Fields a newer service adds are ignored, at every level.
	future := replaceOnce(t, body, `"port":22`, `"port":22,"region":"ord"`)
	future = replaceOnce(t, future, `"login_label":"laptop"`, `"login_label":"laptop","added_later":[1]`)
	future = replaceOnce(t, future, `"next":`, `"total":1,"next":`)
	var l protocol.SessionList
	require.NoError(t, json.Unmarshal(future, &l))
	require.NoError(t, l.Validate("owner"))
	require.Equal(t, page, l)
}

func TestRelayAddressRules(t *testing.T) {
	for _, ok := range []protocol.RelayAddress{{Host: "relay.example", Port: 22}, {Host: "127.0.0.1", Port: 2222}, {Host: "::1", Port: 65535}} {
		require.NoError(t, ok.Validate(), ok)
	}
	for _, bad := range []protocol.RelayAddress{{}, {Host: "relay.example"}, {Port: 22}, {Host: "Relay.Example", Port: 22}, {Host: "relay.example:22", Port: 22},
		{Host: "[::1]", Port: 22}, {Host: "0:0::1", Port: 22}, {Host: "relay_example", Port: 22}, {Host: "fe80::1%en0", Port: 22}} {
		require.Error(t, bad.Validate(), bad)
	}
}
