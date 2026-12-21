package landlock

import (
	"testing"

	ll "github.com/landlock-lsm/go-landlock/landlock/syscall"
)

func TestPermissionPrettyPrint(t *testing.T) {
	for _, tc := range []struct {
		p    PermissionSet
		want string
	}{
		{p: 0, want: "∅"},
		{p: ll.PermissionNamespaceUse, want: "{namespace_use}"},
		{p: ll.PermissionCapabilityUse, want: "{capability_use}"},
		{p: supportedPermissions, want: "{namespace_use,capability_use}"},
		{p: ll.PermissionNamespaceUse | 1<<63, want: "{namespace_use,1<<63}"},
	} {
		got := tc.p.String()
		if got != tc.want {
			t.Errorf("PermissionSet(%08x).String() = %q, want %q", uint64(tc.p), got, tc.want)
		}
	}
}

func TestPermissionValid(t *testing.T) {
	for _, tc := range []struct {
		p    PermissionSet
		want bool
	}{
		{p: 0, want: true},
		{p: ll.PermissionNamespaceUse, want: true},
		{p: ll.PermissionCapabilityUse, want: true},
		{p: supportedPermissions, want: true},
		{p: 1 << 2, want: false},
		{p: 1 << 63, want: false},
	} {
		got := tc.p.valid()
		if got != tc.want {
			t.Errorf("PermissionSet(%08x).valid() = %v, want %v", uint64(tc.p), got, tc.want)
		}
	}
}
