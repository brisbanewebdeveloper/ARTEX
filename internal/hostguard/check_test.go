package hostguard

import "testing"

func TestReadOnlyApprovalMount(t *testing.T) {
	const ro = "1 2 3:4 /approval /run/artex-isolated-vm ro,nosuid - ext4 /device rw"
	const rw = "2 1 3:4 /approval /run/artex-isolated-vm rw,nosuid - ext4 /device ro"
	for _, tt := range []struct {
		line string
		ok   bool
	}{
		{ro, true},
		{rw, false},
		{ro + "\n" + rw, false},
		{rw + "\n" + ro, false},
		{ro + "\n" + ro, false},
		{"1 2 3:4 /approval /run/artex-isolated-vm ro,rw - ext4 /device rw", false},
		{"1 2 3:4 /approval /run/artex-isolated-vm ro -", false},
		{"1 2 3:4 /approval /run/artex-isolated-vm ro shared:1 - ext4 /device rw", true},
		{"1 2 3:4 /approval /run/artex-isolated-vm-other ro - ext4 /device rw", false},
		{"", false},
	} {
		if readOnlyMount([]byte(tt.line)) != tt.ok {
			t.Errorf("incorrect mount decision for %q", tt.line)
		}
	}
}
