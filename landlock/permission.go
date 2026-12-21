package landlock

// PermissionSet is a set of Landlockable per-category permissions.
type PermissionSet uint64

var permissionNames = []string{
	"namespace_use",
	"capability_use",
}

var supportedPermissions = PermissionSet((1 << len(permissionNames)) - 1)

func (p PermissionSet) String() string {
	return accessSetString(uint64(p), permissionNames)
}

func (p PermissionSet) isSubset(b PermissionSet) bool {
	return p&b == p
}

func (p PermissionSet) intersect(b PermissionSet) PermissionSet {
	return p & b
}

func (p PermissionSet) isEmpty() bool {
	return p == 0
}

func (p PermissionSet) valid() bool {
	return p.isSubset(supportedPermissions)
}
