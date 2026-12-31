// Package donate holds where DPIShield can be supported: its own GitHub page
// (for a star), the AutoDPI author's GitHub Sponsors page and his two crypto
// addresses, and, once there is one, the DPIShield project's own support link. The pages
// (internal/ui/web) get them from here; the macOS app keeps its own copy
// (macos-app/Sources/Donate.swift), and a test keeps the two the same.
package donate

const (
	// RepoURL is DPIShield's page on GitHub, where it can be starred.
	RepoURL = "https://github.com/KelixAU/DPIShield"
	// SponsorsURL is the AutoDPI author's GitHub Sponsors page: DPIShield is
	// built on his work, and the panel says so.
	SponsorsURL = "https://github.com/sponsors/Shuushi0"
	// MineURL is where the DPIShield project itself can be supported. It is
	// empty until there is one: the pages show that option only when it is
	// set, so nothing is invented and nobody is sent to the wrong place.
	MineURL = ""
	// BTC is a native SegWit address (bc1q…).
	BTC = "bc1q6pz0swjw3s9usvad8e5lc8vaqvecjf5lqltmxl"
	// USDT is a TRON address (T…), for USDT on TRON (TRC-20) only.
	USDT = "TQMT9wZdSivLBZ9Yp1K45c95um2bqSCBDS"
)
