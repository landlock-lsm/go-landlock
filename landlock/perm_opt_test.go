package landlock

import (
	"testing"

	ll "github.com/landlock-lsm/go-landlock/landlock/syscall"
)

func TestCapabilityRuleString(t *testing.T) {
	for _, tc := range []struct {
		rule CapabilityRule
		want string
	}{
		{rule: UseCapabilities(), want: "ALLOW {capability_use} for capabilities []"},
		{rule: UseCapabilities(21), want: "ALLOW {capability_use} for capabilities [21]"},
		{rule: UseCapabilities(21, 10, 21), want: "ALLOW {capability_use} for capabilities [10 21]"},
		{rule: UseCapabilities(0, 63), want: "ALLOW {capability_use} for capabilities [0 63]"},
		{rule: UseCapabilities(-1), want: "ALLOW {capability_use} for capabilities (invalid)"},
		{rule: UseCapabilities(64), want: "ALLOW {capability_use} for capabilities (invalid)"},
	} {
		got := tc.rule.String()
		if got != tc.want {
			t.Errorf("%#v.String() = %q, want %q", tc.rule, got, tc.want)
		}
	}
}

func TestCapabilityRuleCompatibleWithConfig(t *testing.T) {
	for _, tc := range []struct {
		name string
		rule CapabilityRule
		cfg  Config
		want bool
	}{
		{
			name: "v12",
			rule: UseCapabilities(21),
			cfg:  V12,
			want: true,
		},
		{
			name: "capability_only_config",
			rule: UseCapabilities(21),
			cfg:  Config{HandledPermissions: ll.PermissionCapabilityUse},
			want: true,
		},
		{
			name: "empty_caps_v12",
			rule: UseCapabilities(),
			cfg:  V12,
			want: true,
		},
		{
			name: "unknown_high_cap_in_range_v12",
			rule: UseCapabilities(63),
			cfg:  V12,
			want: true,
		},
		{
			name: "v11_missing_permission",
			rule: UseCapabilities(21),
			cfg:  V11,
			want: false,
		},
		{
			name: "namespace_only_config",
			rule: UseCapabilities(21),
			cfg:  Config{HandledPermissions: ll.PermissionNamespaceUse},
			want: false,
		},
		{
			name: "negative_cap",
			rule: UseCapabilities(-1),
			cfg:  V12,
			want: false,
		},
		{
			name: "cap_too_high",
			rule: UseCapabilities(64),
			cfg:  V12,
			want: false,
		},
		{
			name: "mixed_valid_and_invalid_cap",
			rule: UseCapabilities(10, -1),
			cfg:  V12,
			want: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.rule.compatibleWithConfig(tc.cfg)
			if got != tc.want {
				t.Errorf("%v.compatibleWithConfig(%v) = %v, want %v", tc.rule, tc.cfg, got, tc.want)
			}
		})
	}
}

func TestNamespaceRuleString(t *testing.T) {
	const (
		cloneNewUTS  = 0x04000000
		cloneNewUser = 0x10000000
		cloneNewNet  = 0x40000000
	)
	for _, tc := range []struct {
		rule NamespaceRule
		want string
	}{
		{rule: UseNamespaces(), want: "ALLOW {namespace_use} for namespaces ∅"},
		{rule: UseNamespaces(cloneNewUser), want: "ALLOW {namespace_use} for namespaces {user}"},
		{rule: UseNamespaces(cloneNewUser, cloneNewUTS), want: "ALLOW {namespace_use} for namespaces {uts,user}"},
		{rule: UseNamespaces(cloneNewUser | cloneNewNet), want: "ALLOW {namespace_use} for namespaces {user,net}"},
		{rule: UseNamespaces(1 << 63), want: "ALLOW {namespace_use} for namespaces {1<<63}"},
	} {
		got := tc.rule.String()
		if got != tc.want {
			t.Errorf("%#v.String() = %q, want %q", tc.rule, got, tc.want)
		}
	}
}

func TestNamespaceRuleCompatibleWithConfig(t *testing.T) {
	const cloneNewUser = 0x10000000

	for _, tc := range []struct {
		name string
		rule NamespaceRule
		cfg  Config
		want bool
	}{
		{
			name: "v12",
			rule: UseNamespaces(cloneNewUser),
			cfg:  V12,
			want: true,
		},
		{
			name: "namespace_only_config",
			rule: UseNamespaces(cloneNewUser),
			cfg:  Config{HandledPermissions: ll.PermissionNamespaceUse},
			want: true,
		},
		{
			name: "empty_namespaces_v12",
			rule: UseNamespaces(),
			cfg:  V12,
			want: true,
		},
		{
			name: "unknown_namespace_bit_v12",
			rule: UseNamespaces(1 << 63),
			cfg:  V12,
			want: true,
		},
		{
			name: "v11_missing_permission",
			rule: UseNamespaces(cloneNewUser),
			cfg:  V11,
			want: false,
		},
		{
			name: "capability_only_config",
			rule: UseNamespaces(cloneNewUser),
			cfg:  Config{HandledPermissions: ll.PermissionCapabilityUse},
			want: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.rule.compatibleWithConfig(tc.cfg)
			if got != tc.want {
				t.Errorf("%v.compatibleWithConfig(%v) = %v, want %v", tc.rule, tc.cfg, got, tc.want)
			}
		})
	}
}
