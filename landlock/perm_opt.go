package landlock

import (
	"fmt"
	"strings"

	ll "github.com/landlock-lsm/go-landlock/landlock/syscall"
)

// CapabilityRule is a [Rule] which permits the use of specific Linux
// capabilities.
type CapabilityRule struct {
	permissions PermissionSet
	allowed     uint64
	invalid     bool
}

// UseCapabilities is a [Rule] which grants the right to exercise the
// given Linux capabilities (see capabilities(7)).
//
// Each argument is a capability number between 0 and 63, such as
// unix.CAP_NET_BIND_SERVICE or unix.CAP_SYS_ADMIN from
// golang.org/x/sys/unix:
//
//	err := landlock.V12.BestEffort().Restrict(
//	    landlock.RODirs("/usr", "/bin"),
//	    landlock.UseCapabilities(unix.CAP_NET_BIND_SERVICE),
//	)
//
// Capability numbers below 0 or above 63 are invalid and cause
// restriction to fail with [syscall.EINVAL].  Capability numbers in
// the range 0..63 that are unknown to the running kernel (above
// CAP_LAST_CAP) are silently ignored by the kernel for forward
// compatibility.
//
// Landlock only restricts capabilities that the process would
// otherwise be allowed to use; it never grants capabilities that the
// process does not hold.
//
// This rule is available since Landlock V12.
func UseCapabilities(caps ...int) CapabilityRule {
	r := CapabilityRule{
		permissions: ll.PermissionCapabilityUse,
	}
	for _, c := range caps {
		if c < 0 || c >= 64 {
			r.invalid = true
			continue
		}
		r.allowed |= uint64(1) << c
	}
	return r
}

func (r CapabilityRule) String() string {
	if r.invalid {
		return fmt.Sprintf("ALLOW %v for capabilities (invalid)", r.permissions)
	}
	caps := make([]int, 0)
	for i := range 64 {
		if r.allowed&(uint64(1)<<i) != 0 {
			caps = append(caps, i)
		}
	}
	return fmt.Sprintf("ALLOW %v for capabilities %v", r.permissions, caps)
}

func (r CapabilityRule) compatibleWithConfig(c Config) bool {
	return !r.invalid && r.permissions.isSubset(c.HandledPermissions)
}

func (r CapabilityRule) downgrade(c Config) (out Rule, ok bool) {
	return CapabilityRule{
		permissions: r.permissions.intersect(c.HandledPermissions),
		allowed:     r.allowed,
	}, true
}

func (r CapabilityRule) addToRuleset(rulesetFD int, c Config) error {
	if r.permissions == 0 || r.allowed == 0 {
		// Adding this to the ruleset would be a no-op
		// and result in an error.
		return nil
	}
	attr := &ll.CapabilityAttr{
		Permissions:         uint64(r.permissions),
		AllowedCapabilities: r.allowed,
	}
	return ll.LandlockAddCapabilityRule(rulesetFD, attr, 0)
}

// NamespaceRule is a [Rule] which permits creating or reassociating
// with specific Linux namespace types.
type NamespaceRule struct {
	permissions PermissionSet
	allowed     uint64
}

// UseNamespaces is a [Rule] which grants the right to create or
// reassociate with (via setns(2)) namespaces of the given types (see
// namespaces(7)).
//
// Each argument is a CLONE_NEW* flag (or bit mask of flags), such as
// unix.CLONE_NEWUSER or unix.CLONE_NEWUTS from golang.org/x/sys/unix:
//
//	err := landlock.V12.BestEffort().Restrict(
//	    landlock.RODirs("/usr", "/bin"),
//	    landlock.UseNamespaces(unix.CLONE_NEWUSER, unix.CLONE_NEWUTS),
//	    landlock.UseCapabilities(unix.CAP_SYS_ADMIN),
//	)
//
// Note that creating or entering non-user namespaces also requires
// CAP_SYS_ADMIN (and entering a mount namespace additionally requires
// CAP_SYS_CHROOT).  When capability use is also restricted (as in
// [V12]), those capabilities must be permitted with [UseCapabilities]
// as well.  Creating a user namespace (CLONE_NEWUSER) does not
// require any capabilities.
//
// Namespace flag bits unknown to the running kernel are silently
// ignored by the kernel for forward compatibility.
//
// This rule is available since Landlock V12.
func UseNamespaces(nsTypes ...uint64) NamespaceRule {
	var allowed uint64
	for _, ns := range nsTypes {
		allowed |= ns
	}
	return NamespaceRule{
		permissions: ll.PermissionNamespaceUse,
		allowed:     allowed,
	}
}

func namespaceBitName(bit int) string {
	switch uint64(1) << bit {
	case 0x00000080: // CLONE_NEWTIME
		return "time"
	case 0x00020000: // CLONE_NEWNS
		return "mnt"
	case 0x02000000: // CLONE_NEWCGROUP
		return "cgroup"
	case 0x04000000: // CLONE_NEWUTS
		return "uts"
	case 0x08000000: // CLONE_NEWIPC
		return "ipc"
	case 0x10000000: // CLONE_NEWUSER
		return "user"
	case 0x20000000: // CLONE_NEWPID
		return "pid"
	case 0x40000000: // CLONE_NEWNET
		return "net"
	default:
		return fmt.Sprintf("1<<%v", bit)
	}
}

func namespaceSetString(ns uint64) string {
	if ns == 0 {
		return "∅"
	}
	var b strings.Builder
	b.WriteByte('{')
	for i := range 64 {
		if ns&(uint64(1)<<i) == 0 {
			continue
		}
		if b.Len() > 1 {
			b.WriteByte(',')
		}
		b.WriteString(namespaceBitName(i))
	}
	b.WriteByte('}')
	return b.String()
}

func (r NamespaceRule) String() string {
	return fmt.Sprintf("ALLOW %v for namespaces %s", r.permissions, namespaceSetString(r.allowed))
}

func (r NamespaceRule) compatibleWithConfig(c Config) bool {
	return r.permissions.isSubset(c.HandledPermissions)
}

func (r NamespaceRule) downgrade(c Config) (out Rule, ok bool) {
	return NamespaceRule{
		permissions: r.permissions.intersect(c.HandledPermissions),
		allowed:     r.allowed,
	}, true
}

func (r NamespaceRule) addToRuleset(rulesetFD int, c Config) error {
	if r.permissions == 0 || r.allowed == 0 {
		// Adding this to the ruleset would be a no-op
		// and result in an error.
		return nil
	}
	attr := &ll.NamespaceAttr{
		Permissions:           uint64(r.permissions),
		AllowedNamespaceTypes: r.allowed,
	}
	return ll.LandlockAddNamespaceRule(rulesetFD, attr, 0)
}
