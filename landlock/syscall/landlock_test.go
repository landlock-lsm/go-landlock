//go:build linux

package syscall

import (
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestRestrictSelfFlags(t *testing.T) {
	if FlagRestrictSelfLogNewExecOn != unix.LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON {
		t.Errorf("FlagRestrictSelfLogNewExecOn differs from x/sys/unix definition; got %v, want %v", FlagRestrictSelfLogNewExecOn, unix.LANDLOCK_RESTRICT_SELF_LOG_NEW_EXEC_ON)
	}

	if FlagRestrictSelfLogSameExecOff != unix.LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF {
		t.Errorf("FlagRestrictSelfLogSameExecOff differs from x/sys/unix definition; got %v, want %v", FlagRestrictSelfLogSameExecOff, unix.LANDLOCK_RESTRICT_SELF_LOG_SAME_EXEC_OFF)
	}

	if FlagRestrictSelfLogSubdomainsOff != unix.LANDLOCK_RESTRICT_SELF_LOG_SUBDOMAINS_OFF {
		t.Errorf("FlagRestrictSelfLogSubdomainsOff differs from x/sys/unix definition; got %v, want %v", FlagRestrictSelfLogSubdomainsOff, unix.LANDLOCK_RESTRICT_SELF_LOG_SUBDOMAINS_OFF)
	}

	if FlagRestrictSelfTSync != unix.LANDLOCK_RESTRICT_SELF_TSYNC {
		t.Errorf("FlagRestrictSelfTSync differs from x/sys/unix definition; got %v, want %v", FlagRestrictSelfTSync, unix.LANDLOCK_RESTRICT_SELF_TSYNC)
	}
}

func TestAccessRights(t *testing.T) {
	for _, tt := range []struct {
		Name        string
		LandlockDef uint64
		SyscallDef  uint64
	}{
		{"FSExecute", AccessFSExecute, unix.LANDLOCK_ACCESS_FS_EXECUTE},
		{"FSWriteFile", AccessFSWriteFile, unix.LANDLOCK_ACCESS_FS_WRITE_FILE},
		{"FSReadFile", AccessFSReadFile, unix.LANDLOCK_ACCESS_FS_READ_FILE},
		{"FSReadDir", AccessFSReadDir, unix.LANDLOCK_ACCESS_FS_READ_DIR},
		{"FSRemoveDir", AccessFSRemoveDir, unix.LANDLOCK_ACCESS_FS_REMOVE_DIR},
		{"FSRemoveFile", AccessFSRemoveFile, unix.LANDLOCK_ACCESS_FS_REMOVE_FILE},
		{"FSMakeChar", AccessFSMakeChar, unix.LANDLOCK_ACCESS_FS_MAKE_CHAR},
		{"FSMakeDir", AccessFSMakeDir, unix.LANDLOCK_ACCESS_FS_MAKE_DIR},
		{"FSMakeReg", AccessFSMakeReg, unix.LANDLOCK_ACCESS_FS_MAKE_REG},
		{"FSMakeSock", AccessFSMakeSock, unix.LANDLOCK_ACCESS_FS_MAKE_SOCK},
		{"FSMakeFifo", AccessFSMakeFifo, unix.LANDLOCK_ACCESS_FS_MAKE_FIFO},
		{"FSMakeBlock", AccessFSMakeBlock, unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK},
		{"FSMakeSym", AccessFSMakeSym, unix.LANDLOCK_ACCESS_FS_MAKE_SYM},
		{"FSRefer", AccessFSRefer, unix.LANDLOCK_ACCESS_FS_REFER},
		{"FSTruncate", AccessFSTruncate, unix.LANDLOCK_ACCESS_FS_TRUNCATE},
		{"FSIoctlDev", AccessFSIoctlDev, unix.LANDLOCK_ACCESS_FS_IOCTL_DEV},
		// TODO: compare with unix.LANDLOCK_ACCESS_FS_RESOLVE_UNIX when available.
		{"FSResolveUnix", AccessFSResolveUnix, 1 << 16},
		{"NetBindTCP", AccessNetBindTCP, unix.LANDLOCK_ACCESS_NET_BIND_TCP},
		{"NetConnectTCP", AccessNetConnectTCP, unix.LANDLOCK_ACCESS_NET_CONNECT_TCP},
		// TODO: compare with unix.LANDLOCK_ACCESS_NET_BIND_UDP when available.
		{"NetBindUDP", AccessNetBindUDP, 1 << 2},
		// TODO: compare with unix.LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP when available.
		{"NetConnectSendUDP", AccessNetConnectSendUDP, 1 << 3},
		// TODO: compare with unix.LANDLOCK_PERMISSION_NAMESPACE_USE when available.
		{"PermissionNamespaceUse", PermissionNamespaceUse, 1 << 0},
		// TODO: compare with unix.LANDLOCK_PERMISSION_CAPABILITY_USE when available.
		{"PermissionCapabilityUse", PermissionCapabilityUse, 1 << 1},
	} {
		t.Run(tt.Name, func(t *testing.T) {
			if tt.LandlockDef != tt.SyscallDef {
				t.Errorf("Landlock definition differs from x/sys/unix definition; got %v, want %v", tt.LandlockDef, tt.SyscallDef)
			}
		})
	}
}

func TestRestrictSelfNoNewPrivsFlag(t *testing.T) {
	// TODO: compare with unix.LANDLOCK_RESTRICT_SELF_NO_NEW_PRIVS when available.
	if FlagRestrictSelfNoNewPrivs != (1 << 4) {
		t.Errorf("FlagRestrictSelfNoNewPrivs differs from x/sys/unix definition; got %v, want %v", FlagRestrictSelfNoNewPrivs, 1<<4)
	}
}

func TestAddRuleFlags(t *testing.T) {
	// TODO: compare with unix.LANDLOCK_ADD_RULE_QUIET when available.
	if FlagAddRuleQuiet != (1 << 0) {
		t.Errorf("FlagAddRuleQuiet differs from x/sys/unix definition; got %v, want %v", FlagAddRuleQuiet, 1<<0)
	}
}

func TestRuleTypes(t *testing.T) {
	for _, tt := range []struct {
		name string
		got  int
		want int
	}{
		{"PathBeneath", RuleTypePathBeneath, unix.LANDLOCK_RULE_PATH_BENEATH},
		{"NetPort", RuleTypeNetPort, 2},
		{"Namespace", RuleTypeNamespace, 3},
		{"Capability", RuleTypeCapability, 4},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Errorf("RuleType%s = %v, want %v", tt.name, tt.got, tt.want)
			}
		})
	}
}

func TestStructSizes(t *testing.T) {
	for _, tt := range []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"RulesetAttr", unsafe.Sizeof(RulesetAttr{}), 56},
		{"NetPortAttr", unsafe.Sizeof(NetPortAttr{}), 16},
		{"NamespaceAttr", unsafe.Sizeof(NamespaceAttr{}), 24},
		{"CapabilityAttr", unsafe.Sizeof(CapabilityAttr{}), 24},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Errorf("unsafe.Sizeof(%s{}) = %v, want %v", tt.name, tt.got, tt.want)
			}
		})
	}
}
