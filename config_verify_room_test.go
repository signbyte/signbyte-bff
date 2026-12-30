package portalapi

import (
	"testing"

	"github.com/go-quicktest/qt"
)

// One file of the permitted size always fits what all clients may have held: a
// smaller total stops the start, as does no place to check in.
func TestTheVerifyRoomSettingsAreCheckedAtTheStart(t *testing.T) {
	// VERIFY_MAX_BYTES by default, and the room a multipart request adds.
	const least = "27262976"

	for name, c := range map[string]struct {
		setting, value string
		starts         bool
	}{
		"the least total":         {"VERIFY_UPLOAD_BYTES_TOTAL", least, true},
		"a byte under it":         {"VERIFY_UPLOAD_BYTES_TOTAL", "27262975", false},
		"no total":                {"VERIFY_UPLOAD_BYTES_TOTAL", "0", false},
		"one place":               {"VERIFY_CHECKS_AT_ONCE", "1", true},
		"no place":                {"VERIFY_CHECKS_AT_ONCE", "0", false},
		"a larger file limit":     {"VERIFY_MAX_BYTES", "133169152", true},
		"a file limit over total": {"VERIFY_MAX_BYTES", "133169153", false},
	} {
		t.Run(name, func(t *testing.T) {
			err := startWith(t, c.setting, c.value)
			qt.Check(t, qt.Equals(err == nil, c.starts), qt.Commentf("%v", err))
		})
	}
}
