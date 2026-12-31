//go:build !windows

package update

import (
	"os"
	"testing"
)

// The tests run where the release is built, which is not a Mac, and the app
// bundle is part of what they exercise: it is turned on for the whole package.
func TestMain(m *testing.M) {
	appTarget = true
	os.Exit(m.Run())
}
