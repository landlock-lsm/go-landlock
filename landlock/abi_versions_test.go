package landlock

import (
	"testing"
)

func TestABIVersionsIncrementing(t *testing.T) {
	for i, abiInfo := range abiInfos {
		if i != abiInfo.version {
			t.Errorf("abiInfos[%d].version = %d, want %d", i, abiInfo.version, i)
		}
	}
}

func TestSupportedAccessFS(t *testing.T) {
	got := abiInfos[12].supportedAccessFS
	want := supportedAccessFS

	if got != want {
		t.Errorf("V12 supported access FS: got %v, want %v", got, want)
	}
}

func TestSupportedAccessNet(t *testing.T) {
	got := abiInfos[12].supportedAccessNet
	want := supportedAccessNet

	if got != want {
		t.Errorf("V12 supported access Net: got %v, want %v", got, want)
	}
}

func TestSupportedScoped(t *testing.T) {
	got := abiInfos[12].supportedScoped
	want := supportedScoped

	if got != want {
		t.Errorf("V12 supported scoped: got %v, want %v", got, want)
	}
}

func TestSupportedPermissions(t *testing.T) {
	got := abiInfos[12].supportedPermissions
	want := supportedPermissions

	if got != want {
		t.Errorf("V12 supported permissions: got %v, want %v", got, want)
	}
}
