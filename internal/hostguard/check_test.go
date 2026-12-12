package hostguard

import "testing"

func TestReadOnlyApprovalMount(t *testing.T) {
	for _, tt := range []struct {
		line string
		ok   bool
	}{
		{"1 2 3:4 /approval /run/artex-isolated-vm ro,nosuid - ext4 /device rw", true},
		{"1 2 3:4 /approval /run/artex-isolated-vm rw,nosuid - ext4 /device ro", false},
		{"1 2 3:4 /approval /run/artex-isolated-vm-other ro - ext4 /device rw", false},
		{"", false},
	} {
		if readOnlyMount([]byte(tt.line)) != tt.ok {
			t.Errorf("incorrect mount decision for %q", tt.line)
		}
	}
}
