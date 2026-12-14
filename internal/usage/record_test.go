package usage

import (
	"bytes"
	"reflect"
	"testing"

	"github.com/stretchr/testify/require"
)

// Ignoring any scope component can silently join unrelated deployments or
// tenants; adding region or generation splits one reconnect-capable session.
func TestUsageIdentity(t *testing.T) {
	key := bytes.Repeat([]byte{0x35}, 32)
	newIdentity := func(scope, region string, key []byte) *Identity {
		i, err := NewIdentity(scope, region, key)
		require.NoError(t, err)
		return i
	}
	iad := newIdentity("study-one", "iad", key)
	fra := newIdentity("study-one", "fra", key)
	iadSession := iad.Session("delegated", "tenant-one", "session-one")
	fraSession := fra.Session("delegated", "tenant-one", "session-one")
	require.Equal(t, iadSession, fraSession)
	require.Regexp(t, "^[0-9a-f]{32}$", iadSession)
	require.NotEqual(t, iadSession, iad.Session("delegated", "tenant-two", "session-one"))
	require.NotEqual(t, iadSession, iad.Session("local", "tenant-one", "session-one"))
	require.NotEqual(t, iadSession, iad.Session("delegated", "tenant-one", "session-two"))
	require.NotEqual(t, iadSession, newIdentity("study-two", "iad", key).Session("delegated", "tenant-one", "session-one"))
	require.NotEqual(t, iadSession, newIdentity("study-one", "iad", bytes.Repeat([]byte{0x36}, 32)).Session("delegated", "tenant-one", "session-one"))
	require.Equal(t, iad.Session("local", "ignored-one", "session-one"), iad.Session("local", "ignored-two", "session-one"))
	require.NotEqual(t, iad.Session("delegated", "a", "bc"), iad.Session("delegated", "ab", "c"))
	first := iad.NewRecord("delegated", "tenant-one", "session-one", 1)
	second := fra.NewRecord("delegated", "tenant-one", "session-one", 2)
	require.Equal(t, first.Session, second.Session)
	require.Equal(t, first.KeyVersion, second.KeyVersion)
	require.NotEqual(t, first.Registration, second.Registration)
	require.Regexp(t, "^[0-9a-f]{32}$", first.Registration)
	require.Equal(t, uint64(1), first.Generation)
	require.Equal(t, uint64(2), second.Generation)
	rotated := newIdentity("study-one", "iad", bytes.Repeat([]byte{0x36}, 32)).NewRecord("delegated", "tenant-one", "session-one", 1)
	require.NotEqual(t, first.KeyVersion, rotated.KeyVersion)
	require.NotEqual(t, first.KeyVersion, newIdentity("study-two", "iad", key).NewRecord("delegated", "tenant-one", "session-one", 1).KeyVersion)
	require.NotEqual(t, first.KeyVersion, first.Session)
	legacyOne := iad.NewRecord("local", "", "raw-legacy", 0)
	legacyTwo := iad.NewRecord("local", "", "raw-legacy", 0)
	require.NotEqual(t, legacyOne.Session, legacyTwo.Session)
	require.NotEqual(t, legacyOne.Session, iad.Session("local", "", legacyOne.Registration))
	key[0]++
	require.Equal(t, iadSession, iad.Session("delegated", "tenant-one", "session-one"), "identity owns its key")
}

func TestUsageIdentityConfiguration(t *testing.T) {
	for _, tc := range []struct {
		scope string
		key   []byte
	}{
		{"", bytes.Repeat([]byte{1}, 32)}, {" \t", bytes.Repeat([]byte{1}, 32)}, {"study", nil}, {"study", []byte("short")},
		{"study", bytes.Repeat([]byte{1}, 31)}, {"study", bytes.Repeat([]byte{1}, 33)},
		{"private scope", bytes.Repeat([]byte{1}, 32)}, {string(bytes.Repeat([]byte{'a'}, 65)), bytes.Repeat([]byte{1}, 32)},
	} {
		i, err := NewIdentity(tc.scope, "", tc.key)
		require.Error(t, err)
		require.Nil(t, i)
	}
	i, err := NewIdentity("study", "", bytes.Repeat([]byte{1}, 32))
	require.NoError(t, err)
	r := i.NewRecord("local", "", "session", 1)
	require.Equal(t, "unknown", r.Region)
	require.Equal(t, "study", r.DeploymentScope)
	require.Equal(t, uint64(1), r.SchemaVersion)
	for _, region := range []string{"bad region", "../slash", "é", string(bytes.Repeat([]byte{'a'}, 65))} {
		i, err := NewIdentity("study", region, bytes.Repeat([]byte{1}, 32))
		require.Error(t, err)
		require.Nil(t, i)
	}
}

// A slice, map, pointer or interface would allow a delayed output to observe
// mutation. Times are immutable value objects; all other fields are scalar or
// recursively fixed arrays/structs, including the embedded Totals.
func TestUsageIdentityRecordValue(t *testing.T) {
	var inspect func(reflect.Type)
	inspect = func(typ reflect.Type) {
		if typ.PkgPath() == "time" && typ.Name() == "Time" {
			return
		}
		switch typ.Kind() {
		case reflect.Array:
			inspect(typ.Elem())
		case reflect.Struct:
			for n := range typ.NumField() {
				inspect(typ.Field(n).Type)
			}
		case reflect.Slice, reflect.Map, reflect.Pointer, reflect.Interface, reflect.Func, reflect.Chan:
			t.Fatalf("record contains mutable reference %s", typ)
		}
	}
	inspect(reflect.TypeFor[Record]())
}
