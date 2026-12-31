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
	// MineURL is where the DPIShield project itself can be supported, if a
	// page ever exists. Empty today: the panel shows a link only when it is
	// set, so nothing is invented and nobody is sent to the wrong place.
	MineURL = ""
	// MineBTC is DPIShield's own Bitcoin address, for the work on this side of
	// the project. Separate from BTC above, which is the AutoDPI author's.
	MineBTC = "bc1qmqpttj5elqpzp2gwnunx73yv5tgtkmsrm3yyay"
	// BTC is a native SegWit address (bc1q…).
	// BTC and USDT were the AutoDPI author's, shown in the donate panel until
	// DPIShield had its own address. Empty keeps them out of the app, the CLI
	// and the README.
	BTC = ""
	// USDT is a TRON address (T…), for USDT on TRON (TRC-20) only.
	USDT = ""
)
