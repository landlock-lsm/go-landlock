package landlock

import (
	"fmt"
	"testing"

	ll "github.com/landlock-lsm/go-landlock/landlock/syscall"
)

func TestConfigString(t *testing.T) {
	for _, tc := range []struct {
		cfg  Config
		want string
	}{
		{
			cfg:  Config{HandledAccessFS: 0, HandledAccessNet: 0},
			want: "{Landlock V0; FS: ∅; Net: ∅; Scoped: ∅; Permissions: ∅}",
		},
		{
			cfg:  Config{HandledAccessFS: ll.AccessFSWriteFile},
			want: "{Landlock V1; FS: {write_file}; Net: ∅; Scoped: ∅; Permissions: ∅}",
		},
		{
			cfg:  Config{HandledAccessNet: ll.AccessNetBindTCP},
			want: "{Landlock V4; FS: ∅; Net: {bind_tcp}; Scoped: ∅; Permissions: ∅}",
		},
		{
			cfg:  V1,
			want: "{Landlock V1; FS: all; Net: ∅; Scoped: ∅; Permissions: ∅}",
		},
		{
			cfg:  V1.BestEffort(),
			want: "{Landlock V1; FS: all; Net: ∅; Scoped: ∅; Permissions: ∅ (best effort)}",
		},
		{
			cfg:  V5,
			want: "{Landlock V5; FS: all; Net: all; Scoped: ∅; Permissions: ∅}",
		},
		{
			cfg:  V6,
			want: "{Landlock V6; FS: all; Net: all; Scoped: all; Permissions: ∅}",
		},
		{
			// V7 and V8 are the same as V6...
			cfg:  V7,
			want: "{Landlock V6; FS: all; Net: all; Scoped: all; Permissions: ∅}",
		},
		{
			cfg:  V8,
			want: "{Landlock V6; FS: all; Net: all; Scoped: all; Permissions: ∅}",
		},
		{
			cfg:  V9,
			want: "{Landlock V9; FS: all; Net: all; Scoped: all; Permissions: ∅}",
		},
		{
			cfg:  V10,
			want: "{Landlock V10; FS: all; Net: all; Scoped: all; Permissions: ∅}",
		},
		{
			// V11 is the same as V10...
			cfg:  V11,
			want: "{Landlock V10; FS: all; Net: all; Scoped: all; Permissions: ∅}",
		},
		{
			cfg:  V12,
			want: "{Landlock V12; FS: all; Net: all; Scoped: all; Permissions: all}",
		},
		{
			cfg:  Config{HandledAccessNet: ll.AccessNetBindUDP},
			want: "{Landlock V10; FS: ∅; Net: {bind_udp}; Scoped: ∅; Permissions: ∅}",
		},
		{
			cfg:  Config{HandledPermissions: ll.PermissionCapabilityUse},
			want: "{Landlock V12; FS: ∅; Net: ∅; Scoped: ∅; Permissions: {capability_use}}",
		},
		{
			// ...unless you enable one of the logging flags.
			cfg:  V7.EnableLoggingForSubprocesses(),
			want: "{Landlock V7; FS: all; Net: all; Scoped: all; Permissions: ∅ (flags: log_new_exec_on)}",
		},
		{
			// ...or some other ones.
			cfg:  V7.DisableLoggingForOriginatingProcess().DisableLoggingForSubdomains(),
			want: "{Landlock V7; FS: all; Net: all; Scoped: all; Permissions: ∅ (flags: log_same_exec_off,log_subdomains_off)}",
		},
		{
			// Quieting requires V10, even if the restricted
			// access rights would work on older versions.
			cfg:  V10.QuietAll(),
			want: "{Landlock V10; FS: all; Net: all; Scoped: all; Permissions: ∅ (quiet)}",
		},
		{
			// Quieting alone already requires V10.
			cfg:  Config{}.QuietAll(),
			want: "{Landlock V10; FS: ∅; Net: ∅; Scoped: ∅; Permissions: ∅ (quiet)}",
		},
		{
			cfg:  V10.QuietAll().BestEffort(),
			want: "{Landlock V10; FS: all; Net: all; Scoped: all; Permissions: ∅ (quiet) (best effort)}",
		},
		{
			cfg:  V12.QuietAll().BestEffort(),
			want: "{Landlock V12; FS: all; Net: all; Scoped: all; Permissions: all (quiet) (best effort)}",
		},
		{
			cfg:  Config{HandledAccessFS: 1 << 63},
			want: "{Landlock V???; FS: {1<<63}; Net: ∅; Scoped: ∅; Permissions: ∅}",
		},
	} {
		got := tc.cfg.String()
		if got != tc.want {
			t.Errorf("cfg.String() = %q, want %q", got, tc.want)
		}
	}
}

func TestNewConfig(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []any
		want Config
	}{
		{
			name: "fs_write_file",
			args: []any{AccessFSSet(ll.AccessFSWriteFile)},
			want: Config{HandledAccessFS: ll.AccessFSWriteFile},
		},
		{
			name: "fs_refer",
			args: []any{AccessFSSet(ll.AccessFSRefer)},
			want: Config{HandledAccessFS: ll.AccessFSRefer},
		},
		{
			name: "net_bind",
			args: []any{AccessNetSet(ll.AccessNetBindTCP)},
			want: Config{HandledAccessNet: ll.AccessNetBindTCP},
		},
		{
			name: "net_connect_send_udp",
			args: []any{AccessNetSet(ll.AccessNetConnectSendUDP)},
			want: Config{HandledAccessNet: ll.AccessNetConnectSendUDP},
		},
		{
			name: "scoped_signal",
			args: []any{ScopedSet(ll.ScopeSignal)},
			want: Config{Scoped: ll.ScopeSignal},
		},
		{
			name: "permission_capability_use",
			args: []any{PermissionSet(ll.PermissionCapabilityUse)},
			want: Config{HandledPermissions: ll.PermissionCapabilityUse},
		},
		{
			name: "christmas_tree",
			args: []any{
				AccessFSSet(ll.AccessFSReadDir | ll.AccessFSReadFile),
				AccessNetSet(ll.AccessNetBindTCP | ll.AccessNetConnectTCP),
				ScopedSet(ll.ScopeSignal | ll.ScopeAbstractUnixSocket),
				PermissionSet(ll.PermissionNamespaceUse | ll.PermissionCapabilityUse),
			},
			want: Config{
				HandledAccessFS:    ll.AccessFSReadDir | ll.AccessFSReadFile,
				HandledAccessNet:   ll.AccessNetBindTCP | ll.AccessNetConnectTCP,
				Scoped:             ll.ScopeSignal | ll.ScopeAbstractUnixSocket,
				HandledPermissions: ll.PermissionNamespaceUse | ll.PermissionCapabilityUse,
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := NewConfig(tt.args...)
			if err != nil {
				t.Errorf("NewConfig(): want success, got %v", err)
			}
			if *cfg != tt.want {
				t.Errorf("cfg = %v, want %v", cfg, tt.want)
			}
		})
	}
}

func TestNewConfigEmpty(t *testing.T) {
	// Constructing an empty config is a bit pointless, but should work.
	c, err := NewConfig()
	if err != nil {
		t.Errorf("NewConfig(): expected success, got %v", err)
	}
	want := AccessFSSet(0)
	if c.HandledAccessFS != want {
		t.Errorf("c.HandledAccessFS = %v, want %v", c.HandledAccessFS, want)
	}
}

func TestNewConfigFailures(t *testing.T) {
	for _, args := range [][]any{
		{ll.AccessFSWriteFile},
		{123},
		{"a string"},
		{"foo", 42},
		// May not specify two AccessFSSets
		{AccessFSSet(ll.AccessFSWriteFile), AccessFSSet(ll.AccessFSReadFile)},
		// May not specify an unsupported AccessFSSet value
		{AccessFSSet(1 << 17)},
		{AccessFSSet(1 << 63)},
		// May not specify an unsupported AccessNetSet value
		{AccessNetSet(1 << 4)},
		{AccessNetSet(1 << 63)},
		// May not specify an unsupported ScopedSet value
		{ScopedSet(1 << 2)},
		{ScopedSet(1 << 63)},
		// May not specify two PermissionSets
		{PermissionSet(ll.PermissionNamespaceUse), PermissionSet(ll.PermissionCapabilityUse)},
		// May not specify an unsupported PermissionSet value
		{PermissionSet(1 << 2)},
		{PermissionSet(1 << 63)},
	} {
		_, err := NewConfig(args...)
		if err == nil {
			t.Errorf("NewConfig(%v) success, expected error", args)
		}
	}
}

func TestConfigValid(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  Config
		want bool
	}{
		{name: "empty", cfg: Config{}, want: true},
		{name: "v1", cfg: V1, want: true},
		{name: "v10", cfg: V10, want: true},
		{name: "v10_best_effort", cfg: V10.BestEffort(), want: true},
		{name: "v10_quiet", cfg: V10.QuietAll(), want: true},
		{name: "v11", cfg: V11, want: true},
		{name: "v12", cfg: V12, want: true},
		{name: "v12_quiet", cfg: V12.QuietAll(), want: true},
		{
			name: "unknown_fs_right",
			cfg:  Config{HandledAccessFS: 1 << 17},
			want: false,
		},
		{
			name: "unknown_fs_right_high",
			cfg:  Config{HandledAccessFS: 1 << 63},
			want: false,
		},
		{
			name: "known_and_unknown_fs_rights",
			cfg:  Config{HandledAccessFS: ll.AccessFSReadFile | 1<<63},
			want: false,
		},
		{
			name: "unknown_net_right",
			cfg:  Config{HandledAccessNet: 1 << 4},
			want: false,
		},
		{
			name: "unknown_scope",
			cfg:  Config{Scoped: 1 << 2},
			want: false,
		},
		{
			name: "unknown_permission",
			cfg:  Config{HandledPermissions: 1 << 2},
			want: false,
		},
		{
			name: "unknown_right_is_not_excused_by_best_effort",
			cfg:  Config{HandledAccessFS: 1 << 63}.BestEffort(),
			want: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.cfg.valid(); got != tc.want {
				t.Errorf("cfg.valid() = %v, want %v", got, tc.want)
			}
		})
	}
}

// Catches ABI versions added to abiInfos without extending the
// name tables.
func TestPresetConfigsValid(t *testing.T) {
	for i, abi := range abiInfos {
		if cfg := abi.asConfig(); !cfg.valid() {
			t.Errorf("abiInfos[%v].asConfig().valid() = false, want true; cfg = %v", i, cfg)
		}
	}
}

// Access rights which are unknown to the library are not compatible
// with any Landlock ABI version, including the newest one.
func TestCompatibleWithABIUnknownAccessRights(t *testing.T) {
	for _, cfg := range []Config{
		{HandledAccessFS: 1 << 63},
		{HandledAccessNet: 1 << 63},
		{Scoped: 1 << 63},
		{HandledPermissions: 1 << 63},
	} {
		for i, abi := range abiInfos {
			if cfg.compatibleWithABI(abi) {
				t.Errorf("%v.compatibleWithABI(abiInfos[%v]) = true, want false", cfg, i)
			}
		}
	}
}

func TestCompatibleWithABI(t *testing.T) {
	for i, abi := range abiInfos {
		cfg := abi.asConfig()
		t.Run(fmt.Sprintf("V%v", i), func(t *testing.T) {
			// abiInfos[6, 7, 8].asConfig() are all the same.
			if i == 7 || i == 8 {
				i = 6
			}
			// abiInfos[10, 11].asConfig() are the same.
			if i == 11 {
				i = 10
			}
			for j := range i {
				if cfg.compatibleWithABI(abiInfos[j]) {
					t.Errorf("cfg.compatibleWithABI(abiInfos[%v]) = true, want false", j)
				}
			}
			for j := i; j < len(abiInfos); j++ {
				if !cfg.compatibleWithABI(abiInfos[j]) {
					t.Errorf("cfg.compatibleWithABI(abiInfos[%v]) = false, want true", j)
				}
			}
		})
	}
}

func TestRestrictTo(t *testing.T) {
	for i, abi := range abiInfos {
		cfg := abi.asConfig()
		t.Run(fmt.Sprintf("V%v", i), func(t *testing.T) {
			for j := range abiInfos {
				compatCfg := cfg.restrictTo(abiInfos[j])
				if !compatCfg.compatibleWithABI(abiInfos[j]) {
					t.Errorf("compatCfg.compatibleWithABI(abiInfos[%v]) = false, want true", j)
				}
			}
		})
	}
}

func TestRulesetAttr(t *testing.T) {
	for _, tt := range []struct {
		name string
		cfg  Config
		want ll.RulesetAttr
	}{
		{
			name: "no quieting",
			cfg:  V10,
			want: ll.RulesetAttr{
				HandledAccessFS:  (1 << 17) - 1,
				HandledAccessNet: (1 << 4) - 1,
				Scoped:           (1 << 2) - 1,
			},
		},
		{
			name: "v12 includes handled permissions",
			cfg:  V12,
			want: ll.RulesetAttr{
				HandledAccessFS:    (1 << 17) - 1,
				HandledAccessNet:   (1 << 4) - 1,
				Scoped:             (1 << 2) - 1,
				HandledPermissions: (1 << 2) - 1,
			},
		},
		{
			name: "quiet masks mirror the handled sets",
			cfg:  V10.QuietAll(),
			want: ll.RulesetAttr{
				HandledAccessFS:  (1 << 17) - 1,
				HandledAccessNet: (1 << 4) - 1,
				Scoped:           (1 << 2) - 1,
				QuietAccessFS:    (1 << 17) - 1,
				QuietAccessNet:   (1 << 4) - 1,
				QuietScoped:      (1 << 2) - 1,
			},
		},
		{
			// The quiet masks must stay a subset of the handled
			// sets, so they only cover what the Config restricts.
			name: "quiet masks stay within the handled sets",
			cfg:  Config{HandledAccessFS: ll.AccessFSReadFile}.QuietAll(),
			want: ll.RulesetAttr{
				HandledAccessFS: ll.AccessFSReadFile,
				QuietAccessFS:   ll.AccessFSReadFile,
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.cfg.rulesetAttr(); got != tt.want {
				t.Errorf("%v.rulesetAttr() = %+v, want %+v", tt.cfg, got, tt.want)
			}
		})
	}
}
