//go:build !windows

package paths

const (
	Label = "com.kelixau.dpishield.daemon"
	Plist = "/Library/LaunchDaemons/" + Label + ".plist"
	Link  = "/usr/local/bin/dpishield"
)

const exeSuffix = ""

func systemDefault() Set {
	return under("/Library/Application Support/DPIShield", "/var/run/dpishield.sock", "/var/log/dpishield.log")
}
