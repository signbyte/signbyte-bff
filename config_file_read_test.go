package portalapi

import (
	"testing"
	"time"

	"github.com/go-quicktest/qt"
)

// startWith tries to start the application with one setting changed, answering the
// error of the start. It is called from a test of its own, so the settings it puts
// in the environment are gone when that test ends.
func startWith(t *testing.T, name, value string) error {
	t.Helper()

	t.Setenv("METRICS_ENABLED", "false")
	t.Setenv("SERVICE_NAME", "signbyte-bff")
	t.Setenv("ENVIRONMENT", "development")
	t.Setenv("AUTH_ISSUER_URL", "http://localhost:8080")
	t.Setenv("SERVICE_AUDIENCE", "svc:portal-api")
	t.Setenv("AUTH_REDIRECT_URI", "http://localhost:8080/api/portal/v1/login/callback")
	t.Setenv("POST_LOGIN_URL", "http://localhost:8080/")
	t.Setenv(name, value)

	_, err := New(nil, "0.0.0-test")

	return err
}

// An upload is read within ten minutes, in windows of 30 seconds, from a sender that
// keeps up 16 KiB/s, and a person may have two open, unless the deployment says
// otherwise.
func TestFileReadSettingsHaveTheirDefaultsAndAreBoundFromTheEnvironment(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		c := TestApp(t).Config()
		qt.Check(t, qt.Equals(c.FileReadTimeout, 10*time.Minute))
		qt.Check(t, qt.Equals(c.FileReadStall, 30*time.Second))
		qt.Check(t, qt.Equals(c.FileReadMinRate, int64(16384)))
		qt.Check(t, qt.Equals(c.FilesPerPerson, 2))
	})

	t.Run("from the environment", func(t *testing.T) {
		t.Setenv("FILE_READ_TIMEOUT", "15m")
		t.Setenv("FILE_READ_STALL", "45s")
		t.Setenv("FILE_READ_MIN_RATE", "2048")
		t.Setenv("FILES_PER_PERSON", "4")
		c := TestApp(t).Config()
		qt.Check(t, qt.Equals(c.FileReadTimeout, 15*time.Minute))
		qt.Check(t, qt.Equals(c.FileReadStall, 45*time.Second))
		qt.Check(t, qt.Equals(c.FileReadMinRate, int64(2048)))
		qt.Check(t, qt.Equals(c.FilesPerPerson, 4))
	})
}

// A window, a ceiling or a minimum rate of zero, or out of range, or not a number
// stops the start, as does a count of uploads outside 1 to 8. Each value is tried
// alone, in a test of its own.
func TestAFileReadSettingOutOfRangeStopsTheStart(t *testing.T) {
	for name, values := range map[string][]string{
		"FILE_READ_TIMEOUT":  {"0", "0s", "-1m", "soon"},
		"FILE_READ_STALL":    {"0", "0s", "-5s", "soon"},
		"FILE_READ_MIN_RATE": {"0", "-1", "10485761", "fast"},
		"FILES_PER_PERSON":   {"0", "-1", "9", "two"},
	} {
		for _, value := range values {
			t.Run(name+"="+value, func(t *testing.T) {
				qt.Check(t, qt.IsNotNil(startWith(t, name, value)))
			})
		}
	}
}

// The limits themselves are taken.
func TestAFileReadSettingAtItsLimitStarts(t *testing.T) {
	for name, value := range map[string]string{
		"FILE_READ_TIMEOUT":  "1s",
		"FILE_READ_STALL":    "1s",
		"FILE_READ_MIN_RATE": "10485760",
		"FILES_PER_PERSON":   "8",
	} {
		t.Run(name+"="+value, func(t *testing.T) {
			qt.Check(t, qt.IsNil(startWith(t, name, value)))
		})
	}
}
