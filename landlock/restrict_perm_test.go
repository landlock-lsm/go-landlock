//go:build linux

package landlock_test

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"testing"

	"github.com/landlock-lsm/go-landlock/landlock"
	"github.com/landlock-lsm/go-landlock/landlock/lltest"
	ll "github.com/landlock-lsm/go-landlock/landlock/syscall"
	"golang.org/x/sys/unix"
)

// runInUserUTSNamespace runs f in a subprocess inside a fresh user and
// UTS namespace where the subprocess has UID 0 and full capabilities in
// that user namespace.  If unprivileged user namespace creation is
// unavailable on the host environment, the test is skipped.
func runInUserUTSNamespace(t *testing.T, f func()) {
	t.Helper()

	if os.Getenv("IS_USERNS_SUBPROCESS") != "" {
		f()
		return
	}

	args := append(os.Args[1:], "-test.run=^"+regexp.QuoteMeta(t.Name())+"$")
	t.Setenv("TMPDIR", t.TempDir())

	cmd := exec.CommandContext(t.Context(), os.Args[0], args...)
	cmd.Env = append(os.Environ(), "IS_USERNS_SUBPROCESS=yes")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: unix.CLONE_NEWUSER | unix.CLONE_NEWUTS,
		UidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getuid(), Size: 1},
		},
		GidMappings: []syscall.SysProcIDMap{
			{ContainerID: 0, HostID: os.Getgid(), Size: 1},
		},
		GidMappingsEnableSetgroups: false,
	}

	buf, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if err != nil && !errors.As(err, &exitErr) {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.EINVAL) {
			t.Skipf("Unprivileged user+UTS namespace unavailable: %v", err)
		}
		t.Fatalf("Could not execute test in user+UTS namespace subprocess: %v", err)
	}

	for l := range strings.SplitSeq(string(buf), "\n") {
		if l == "FAIL" {
			defer func() { t.Error("Test failed in subprocess") }()
			continue
		}
		if strings.HasPrefix(l, "--- SKIP") {
			defer func() { t.Skip("Test skipped in subprocess") }()
			continue
		}
		if strings.HasPrefix(l, "===") || strings.HasPrefix(l, "---") || l == "PASS" || l == "" {
			continue
		}
		fmt.Println(l)
	}
}

// spawnNoopWithCloneFlags launches a child process that runs no tests,
// exercising the clone(2) namespace creation path with the given flags
// (without writing uid_map/gid_map/setgroups, which would additionally
// exercise CAP_SETUID, CAP_SETGID, and CAP_SYS_ADMIN).
func spawnNoopWithCloneFlags(t *testing.T, cloneFlags uintptr) error {
	t.Helper()

	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^$")
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Cloneflags: cloneFlags,
	}
	return cmd.Run()
}

func TestRestrictCapabilities(t *testing.T) {
	for _, tc := range []struct {
		name            string
		requiredABI     int
		cfg             landlock.Config
		rules           []landlock.Rule
		wantSethostname error
		wantChroot      error
	}{
		{
			name:        "Unrestricted",
			requiredABI: 0,
			cfg:         landlock.Config{},
		},
		{
			name:        "V11DoesNotRestrictCapabilities",
			requiredABI: 11,
			cfg:         landlock.V11,
			rules:       []landlock.Rule{landlock.RODirs("/")},
		},
		{
			name:            "DenyAllCapabilities",
			requiredABI:     12,
			cfg:             landlock.Config{HandledPermissions: ll.PermissionCapabilityUse},
			wantSethostname: syscall.EPERM,
			wantChroot:      syscall.EPERM,
		},
		{
			name:            "EmptyUseCapabilitiesRule",
			requiredABI:     12,
			cfg:             landlock.Config{HandledPermissions: ll.PermissionCapabilityUse},
			rules:           []landlock.Rule{landlock.UseCapabilities()},
			wantSethostname: syscall.EPERM,
			wantChroot:      syscall.EPERM,
		},
		{
			name:        "AllowSysAdminOnly",
			requiredABI: 12,
			cfg:         landlock.Config{HandledPermissions: ll.PermissionCapabilityUse},
			rules:       []landlock.Rule{landlock.UseCapabilities(unix.CAP_SYS_ADMIN)},
			wantChroot:  syscall.EPERM,
		},
		{
			name:            "AllowSysChrootOnly",
			requiredABI:     12,
			cfg:             landlock.Config{HandledPermissions: ll.PermissionCapabilityUse},
			rules:           []landlock.Rule{landlock.UseCapabilities(unix.CAP_SYS_CHROOT)},
			wantSethostname: syscall.EPERM,
		},
		{
			name:        "AllowSysAdminAndSysChroot",
			requiredABI: 12,
			cfg:         landlock.Config{HandledPermissions: ll.PermissionCapabilityUse},
			rules: []landlock.Rule{
				landlock.UseCapabilities(unix.CAP_SYS_ADMIN, unix.CAP_SYS_CHROOT),
			},
		},
		{
			name:            "UnknownHighCapabilityAcceptedWithoutEffect",
			requiredABI:     12,
			cfg:             landlock.Config{HandledPermissions: ll.PermissionCapabilityUse},
			rules:           []landlock.Rule{landlock.UseCapabilities(62)},
			wantSethostname: syscall.EPERM,
			wantChroot:      syscall.EPERM,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lltest.RequireABI(t, tc.requiredABI)

			runInUserUTSNamespace(t, func() {
				if err := tc.cfg.Restrict(tc.rules...); err != nil {
					t.Fatalf("%v.Restrict(): %v", tc.cfg, err)
				}

				runtime.LockOSThread()
				if err := unix.Sethostname([]byte("lltest")); !errors.Is(err, tc.wantSethostname) {
					t.Errorf("Sethostname() = %v, want %v", err, tc.wantSethostname)
				}
				if err := unix.Chroot("/"); !errors.Is(err, tc.wantChroot) {
					t.Errorf("Chroot(\"/\") = %v, want %v", err, tc.wantChroot)
				}
			})
		})
	}
}

func TestRestrictNamespaces_UnshareAndSetns(t *testing.T) {
	for _, tc := range []struct {
		name           string
		requiredABI    int
		cfg            landlock.Config
		rules          []landlock.Rule
		wantUnshareUTS error
		wantUnshareIPC error
		wantSetnsUTS   error
	}{
		{
			name:        "Unrestricted",
			requiredABI: 0,
			cfg:         landlock.Config{},
		},
		{
			name:        "V11DoesNotRestrictNamespaces",
			requiredABI: 11,
			cfg:         landlock.V11,
			rules:       []landlock.Rule{landlock.RODirs("/")},
		},
		{
			name:           "DenyAllNamespaces",
			requiredABI:    12,
			cfg:            landlock.Config{HandledPermissions: ll.PermissionNamespaceUse},
			wantUnshareUTS: syscall.EPERM,
			wantUnshareIPC: syscall.EPERM,
			wantSetnsUTS:   syscall.EPERM,
		},
		{
			name:           "EmptyUseNamespacesRule",
			requiredABI:    12,
			cfg:            landlock.Config{HandledPermissions: ll.PermissionNamespaceUse},
			rules:          []landlock.Rule{landlock.UseNamespaces()},
			wantUnshareUTS: syscall.EPERM,
			wantUnshareIPC: syscall.EPERM,
			wantSetnsUTS:   syscall.EPERM,
		},
		{
			name:           "AllowUTSOnly",
			requiredABI:    12,
			cfg:            landlock.Config{HandledPermissions: ll.PermissionNamespaceUse},
			rules:          []landlock.Rule{landlock.UseNamespaces(unix.CLONE_NEWUTS)},
			wantUnshareIPC: syscall.EPERM,
		},
		{
			name:           "AllowIPCOnly",
			requiredABI:    12,
			cfg:            landlock.Config{HandledPermissions: ll.PermissionNamespaceUse},
			rules:          []landlock.Rule{landlock.UseNamespaces(unix.CLONE_NEWIPC)},
			wantUnshareUTS: syscall.EPERM,
			wantSetnsUTS:   syscall.EPERM,
		},
		{
			name:        "AllowUTSAndIPC",
			requiredABI: 12,
			cfg:         landlock.Config{HandledPermissions: ll.PermissionNamespaceUse},
			rules:       []landlock.Rule{landlock.UseNamespaces(unix.CLONE_NEWUTS, unix.CLONE_NEWIPC)},
		},
		{
			name:           "UnknownNamespaceBitsAcceptedWithoutEffect",
			requiredABI:    12,
			cfg:            landlock.Config{HandledPermissions: ll.PermissionNamespaceUse},
			rules:          []landlock.Rule{landlock.UseNamespaces(1 << 63)},
			wantUnshareUTS: syscall.EPERM,
			wantUnshareIPC: syscall.EPERM,
			wantSetnsUTS:   syscall.EPERM,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lltest.RequireABI(t, tc.requiredABI)

			runInUserUTSNamespace(t, func() {
				utsFD, err := os.Open("/proc/self/ns/uts")
				if err != nil {
					t.Fatalf("os.Open(/proc/self/ns/uts): %v", err)
				}
				defer utsFD.Close()

				if err := tc.cfg.Restrict(tc.rules...); err != nil {
					t.Fatalf("%v.Restrict(): %v", tc.cfg, err)
				}

				runtime.LockOSThread()
				if err := unix.Unshare(unix.CLONE_NEWUTS); !errors.Is(err, tc.wantUnshareUTS) {
					t.Errorf("Unshare(CLONE_NEWUTS) = %v, want %v", err, tc.wantUnshareUTS)
				}
				if err := unix.Unshare(unix.CLONE_NEWIPC); !errors.Is(err, tc.wantUnshareIPC) {
					t.Errorf("Unshare(CLONE_NEWIPC) = %v, want %v", err, tc.wantUnshareIPC)
				}
				if err := unix.Setns(int(utsFD.Fd()), unix.CLONE_NEWUTS); !errors.Is(err, tc.wantSetnsUTS) {
					t.Errorf("Setns(CLONE_NEWUTS) = %v, want %v", err, tc.wantSetnsUTS)
				}
			})
		})
	}
}

func TestRestrictV12_CombinedPermissions(t *testing.T) {
	for _, tc := range []struct {
		name           string
		rules          []landlock.Rule
		wantCloneUser  error
		wantUnshareUTS error
		wantChroot     error
	}{
		{
			name: "V12WithoutPermissionRulesDeniesAll",
			rules: []landlock.Rule{
				landlock.RODirs("/"),
				landlock.RWDirs("/proc"),
				landlock.RWFiles("/dev/null"),
			},
			wantCloneUser:  syscall.EPERM,
			wantUnshareUTS: syscall.EPERM,
			wantChroot:     syscall.EPERM,
		},
		{
			// User namespace creation needs no capability, while
			// non-user namespaces need both CLONE_NEW* and CAP_SYS_ADMIN.
			name: "V12AllowUserNSAndChroot",
			rules: []landlock.Rule{
				landlock.RODirs("/"),
				landlock.RWDirs("/proc"),
				landlock.RWFiles("/dev/null"),
				landlock.UseNamespaces(unix.CLONE_NEWUSER),
				landlock.UseCapabilities(unix.CAP_SYS_CHROOT),
			},
			wantUnshareUTS: syscall.EPERM,
		},
		{
			// Allowing CLONE_NEWUTS without CAP_SYS_ADMIN still denies
			// UTS namespace creation when capabilities are also restricted.
			name: "V12AllowUTSWithoutSysAdminStillDenied",
			rules: []landlock.Rule{
				landlock.RODirs("/"),
				landlock.RWDirs("/proc"),
				landlock.RWFiles("/dev/null"),
				landlock.UseNamespaces(unix.CLONE_NEWUTS),
			},
			wantCloneUser:  syscall.EPERM,
			wantUnshareUTS: syscall.EPERM,
			wantChroot:     syscall.EPERM,
		},
		{
			name: "V12AllowUTSAndSysAdmin",
			rules: []landlock.Rule{
				landlock.RODirs("/"),
				landlock.RWDirs("/proc"),
				landlock.RWFiles("/dev/null"),
				landlock.UseNamespaces(unix.CLONE_NEWUTS),
				landlock.UseCapabilities(unix.CAP_SYS_ADMIN),
			},
			wantCloneUser: syscall.EPERM,
			wantChroot:    syscall.EPERM,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lltest.RequireABI(t, 12)

			runInUserUTSNamespace(t, func() {
				if err := landlock.V12.Restrict(tc.rules...); err != nil {
					t.Fatalf("V12.Restrict(): %v", err)
				}

				if err := spawnNoopWithCloneFlags(t, unix.CLONE_NEWUSER); !errors.Is(err, tc.wantCloneUser) {
					t.Errorf("clone(CLONE_NEWUSER) = %v, want %v", err, tc.wantCloneUser)
				}

				runtime.LockOSThread()
				if err := unix.Unshare(unix.CLONE_NEWUTS); !errors.Is(err, tc.wantUnshareUTS) {
					t.Errorf("Unshare(CLONE_NEWUTS) = %v, want %v", err, tc.wantUnshareUTS)
				}
				if err := unix.Chroot("/"); !errors.Is(err, tc.wantChroot) {
					t.Errorf("Chroot(\"/\") = %v, want %v", err, tc.wantChroot)
				}
			})
		})
	}
}

func TestRestrictV12_OlderKernels(t *testing.T) {
	t.Run("BestEffortDegradesGracefully", func(t *testing.T) {
		lltest.RunInSubprocess(t, func() {
			cfg := landlock.V12.BestEffort()
			err := cfg.Restrict(
				landlock.RODirs("/"),
				landlock.UseNamespaces(unix.CLONE_NEWUSER),
				landlock.UseCapabilities(unix.CAP_SYS_CHROOT),
			)
			if err != nil {
				t.Errorf("%v.Restrict(): unexpected error: %v", cfg, err)
			}
		})
	})

	t.Run("StrictFailsBelowV12", func(t *testing.T) {
		if v, err := ll.LandlockGetABIVersion(); err == nil && v >= 12 {
			t.Skipf("Requires Landlock < V12, got V%v", v)
		}
		lltest.RunInSubprocess(t, func() {
			if err := landlock.V12.Restrict(landlock.RODirs("/")); err == nil {
				t.Errorf("V12.Restrict() succeeded on kernel < V12, want error")
			}
		})
	})
}
