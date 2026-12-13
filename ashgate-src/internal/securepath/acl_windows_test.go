package securepath

import (
	"golang.org/x/sys/windows"
	"testing"
)

func TestProtectedDescriptor(t *testing.T) {
	for sddl, want := range map[string]bool{
		"O:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FRFX;;;BU)": true,
		"O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)":               true,
		"O:BUD:P(A;;FA;;;BA)":                           false,
		"O:BAD:P(A;;FA;;;BA)(A;;FW;;;BU)":               false,
		"O:BAD:P(A;;FA;;;SY)(A;;0x40;;;WD)":             false,
		"O:BAD:P(A;;WD;;;AU)":                           false,
	} {
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(sddl, err)
		}
		if protectedDescriptor(sd) != want {
			t.Fatal(sddl)
		}
	}
}
