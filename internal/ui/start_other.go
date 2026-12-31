//go:build !windows

package ui

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Shuushi0/AutoDPI/internal/i18n"
	"github.com/Shuushi0/AutoDPI/internal/paths"
)

// HostActions are what a plain `dpishield ui` can do to the installed service
// beside talking to it (Server.Tray), each under the macOS administrator
// prompt: what the menu bar app's power menu does.
func HostActions(p paths.Set) map[string]func() error {
	return map[string]func() error{
		"start-service":   StartService,
		"brake":           func() error { return brake(p) },
		"uninstall":       func() error { return uninstall(p, false) },
		"uninstall-purge": func() error { return uninstall(p, true) },
	}
}

// adminDo runs sh as root under the administrator prompt. cancelled is the
// answer for a declined prompt; failed goes before anything else that went
// wrong.
func adminDo(sh, prompt, cancelled, failed string) error {
	err := runAdminScript(adminScript(sh, prompt))
	if errors.Is(err, errAdminCancelled) {
		return errors.New(cancelled)
	}
	if err != nil {
		return fmt.Errorf("%s%s", failed, err)
	}
	return nil
}

// StartService starts the installed service. enable and bootstrap first: the
// emergency brake takes the job out of launchd, and kickstart alone then
// finds nothing to start; with the job still loaded bootstrap fails, and that
// is fine.
func StartService() error {
	job := "system/" + paths.Label
	return adminDo("/bin/launchctl enable "+job+"; /bin/launchctl bootstrap system "+shQuote(paths.Plist)+" 2>/dev/null; /bin/launchctl kickstart "+job,
		i18n.T("DPIShield servisini başlatmak için yönetici izni gerekiyor.", "DPIShield needs administrator permission to start its service."),
		i18n.T("yönetici izni iptal edildi, servis başlatılmadı", "administrator permission was cancelled; the service was not started"),
		i18n.T("servis başlatılamadı: ", "the service did not start: "))
}

// brake runs the emergency brake script that install keeps in the service's
// folder: DPIShield stopped, the network settings put back.
func brake(p paths.Set) error {
	script := filepath.Join(p.Support, "restore-network.sh")
	if _, err := os.Stat(script); err != nil {
		return errors.New(i18n.T("acil fren betiği (restore-network.sh) bulunamadı", "the emergency brake script (restore-network.sh) was not found"))
	}
	return adminDo("AUTODPI_LANG="+i18n.Lang()+" /bin/bash "+shQuote(script)+" 1>&2",
		i18n.T("Ağı eski hâline getirmek için yönetici izni gerekiyor.", "DPIShield needs administrator permission to put the network back."),
		i18n.T("yönetici izni iptal edildi; hiçbir şey değiştirilmedi", "administrator permission was cancelled; nothing was changed"),
		i18n.T("acil fren tamamlanamadı: ", "the emergency brake did not finish: "))
}

// uninstall runs the installed program's own removal; purge deletes the
// lists, the logs and the settings too.
func uninstall(p paths.Set, purge bool) error {
	sh := "AUTODPI_LANG=" + i18n.Lang() + " " + shQuote(p.Installed) + " uninstall"
	if purge {
		sh += " --purge"
	}
	return adminDo(sh+" 1>&2",
		i18n.T("DPIShield'i kaldırmak için yönetici izni gerekiyor.", "DPIShield needs administrator permission to remove itself."),
		i18n.T("yönetici izni iptal edildi; DPIShield kaldırılmadı", "administrator permission was cancelled; DPIShield was not removed"),
		i18n.T("kaldırılamadı: ", "not removed: "))
}
