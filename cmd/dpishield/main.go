// dpishield: a local, transparent DPI-bypass service for macOS and Windows.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/audit"
	"github.com/Shuushi0/AutoDPI/internal/config"
	"github.com/Shuushi0/AutoDPI/internal/daemon"
	"github.com/Shuushi0/AutoDPI/internal/doctor"
	"github.com/Shuushi0/AutoDPI/internal/embedded"
	"github.com/Shuushi0/AutoDPI/internal/fsx"
	"github.com/Shuushi0/AutoDPI/internal/i18n"
	"github.com/Shuushi0/AutoDPI/internal/ipc"
	"github.com/Shuushi0/AutoDPI/internal/lab"
	"github.com/Shuushi0/AutoDPI/internal/logx"
	"github.com/Shuushi0/AutoDPI/internal/paths"
	"github.com/Shuushi0/AutoDPI/internal/report"
	"github.com/Shuushi0/AutoDPI/internal/selfcheck"
	"github.com/Shuushi0/AutoDPI/internal/service"
	"github.com/Shuushi0/AutoDPI/internal/store"
	"github.com/Shuushi0/AutoDPI/internal/supervise"
	"github.com/Shuushi0/AutoDPI/internal/sysx"
	"github.com/Shuushi0/AutoDPI/internal/ui"
	"github.com/Shuushi0/AutoDPI/internal/update"
	"github.com/Shuushi0/AutoDPI/internal/version"
	"github.com/Shuushi0/AutoDPI/scripts"
)

const usageTR = `dpishield — yerel, şeffaf DPI-bypass servisi

Servis (Windows'ta sudo yerine yönetici terminali; install bir Windows hizmeti kurar):
  sudo dpishield install             root daemon'u kur (uninstall ile kaldır)
  sudo dpishield uninstall [--purge] daemon'u kaldır (--purge: öğrenilen listeler de gider)
  dpishield daemon [--for 2m] [--no-tun] [--test-port N] [--log-file F] [-v]
                                   servisi ön planda çalıştır (--for: süre dolunca kendini kapatır;
                                   --test-port: TUN yerine loopback proxy, root gerekmez)

Kullanım:
  dpishield status                   servisin durumu
  dpishield list [--all]             bu ağın listesi (--all: bütün ağlar)
  dpishield add <alan-adı> [motor]   elle ekle (kalıcı, otomatik silinmez)
  dpishield remove <alan-adı>        listeden çıkar
  dpishield test <host> [--all]      hedefi şimdi doğrula (--all: bütün motorları dene)
  dpishield pause | resume           engel aşmayı durdur / sürdür
  dpishield networks                 bilinen ağlar
  dpishield log [-n 50]              olay günlüğü
  dpishield maint <eylem>            bakım (sudo gerekmez): clear-logs | restart | shutdown | flush-dns |
                                   retest | reset-list | reset-all-lists | reconcile | warp-on | warp-off
  dpishield update [install | skip]  yeni sürümü denetle (install: şimdi kur; skip: bu sürümü atla)

Tanı:
  dpishield doctor                   ön kontroller
  dpishield doh-timing               çözümleyicinin sorguları bu makineden ne kadar sürüyor (TCP ve QUIC)
  dpishield dns-path                 servisin sorguları şu anda hangi taşıma ile gidiyor (gerçek bir sorguyla)
  dpishield stop-conflicts           GoodbyeDPI ve zapret'i durdur (Windows; yönetici)
  dpishield selftest                 bu kopyanın yardımcı programları bu makinede çalışıyor mu (ağa dokunmaz)
  dpishield report [-o DOSYA]        destek raporu: durum, denetimler, liste ve günlük tek zip'te (masaüstüne
                                   yazılır, hiçbir yere gönderilmez; açtığınız sitelerin adlarını içerir)
  dpishield ui [--no-open]           tarayıcıda ayar ve durum sayfası
  dpishield lab [host...]            hangi teknik bu ağda hangi hedefi açıyor (root gerekmez, VPN kapalı olmalı)
  dpishield version

Dil sistemi izler; seçmek için AUTODPI_LANG=tr ya da en, veya ayarlardaki "language" (dil).
`

const usageEN = `dpishield — local, transparent DPI-bypass service

Service (on Windows an administrator terminal instead of sudo; install sets up a Windows service):
  sudo dpishield install             install the root daemon (remove it with uninstall)
  sudo dpishield uninstall [--purge] remove the daemon (--purge: the learned lists go too)
  dpishield daemon [--for 2m] [--no-tun] [--test-port N] [--log-file F] [-v]
                                   run the service in the foreground (--for: stops by itself after that long;
                                   --test-port: a loopback proxy instead of the TUN, no root needed)

Use:
  dpishield status                   the service's state
  dpishield list [--all]             this network's list (--all: every network)
  dpishield add <domain> [engine]    add by hand (kept for good, never dropped automatically)
  dpishield remove <domain>          take off the list
  dpishield test <host> [--all]      check a host now (--all: try every engine)
  dpishield pause | resume           switch the bypass off / on
  dpishield networks                 known networks
  dpishield log [-n 50]              event log
  dpishield maint <action>           maintenance (no sudo needed): clear-logs | restart | shutdown | flush-dns |
                                   retest | reset-list | reset-all-lists | reconcile | warp-on | warp-off
  dpishield update [install | skip]  look for a newer version (install: install it now; skip: skip this version)

Diagnostics:
  dpishield doctor                   pre-flight checks
  dpishield doh-timing               how long the resolver's queries take from this machine (TCP and QUIC)
  dpishield dns-path                 which transport the service's lookups use right now (with a real query)
  dpishield stop-conflicts           stop GoodbyeDPI and zapret (Windows; administrator)
  dpishield selftest                 do this copy's helper programs work on this machine (touches no network)
  dpishield report [-o FILE]         support report: status, checks, the list and the log in one zip (written
                                   to the desktop, sent nowhere; it holds the names of sites you opened)
  dpishield ui [--no-open]           settings and status page in the browser
  dpishield lab [host...]            which technique opens which target on this network (no root, VPN must be off)
  dpishield version

The language follows the system; set AUTODPI_LANG=tr or en, or "language" in the settings, to choose.
`

func usage() string { return i18n.T(usageTR, usageEN) }

func main() {
	service.OwnFolders()
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage())
		os.Exit(2)
	}
	// Internal: `dpishield logged FILE command...` runs that command with
	// everything it prints going to FILE. The apps' own windows use it for
	// what needs an administrator (install, uninstall): a program started
	// through the Windows permission prompt gives back an exit code and
	// nothing else, and "it failed, code 1" is no answer to show someone.
	// In this very process, not in a child: uninstall ends every process
	// named dpishield.exe, and a parent waiting for it went down with them,
	// so a removal that had gone through was reported as failed.
	if os.Args[1] == "logged" {
		if len(os.Args) < 4 {
			fmt.Fprintln(os.Stderr, "usage: dpishield logged FILE command [args...]")
			os.Exit(2)
		}
		f, err := sysx.OpenOutFile(os.Args[2]) // not through a link: this runs elevated
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Stdout, os.Stderr = f, f
		service.OutFile = os.Args[2]
		os.Args = append(os.Args[:1:1], os.Args[3:]...)
	}
	cmd, args := os.Args[1], os.Args[2:]
	// A command that parses no flags used to ignore what followed it:
	// `dpishield pause --help` paused the service. Asking for help prints the
	// help, and a command that takes nothing refuses anything else.
	switch cmd {
	case "status", "pause", "resume", "networks", "doctor", "doh-timing", "dns-path", "selftest", "add", "remove", "maint", "update", "stop-conflicts":
		for _, a := range args {
			if a == "-h" || a == "--help" || a == "-help" || a == "help" {
				fmt.Print(usage())
				return
			}
		}
	}
	switch cmd {
	case "status", "pause", "resume", "networks", "stop-conflicts":
		if len(args) != 0 {
			fmt.Fprintf(os.Stderr, i18n.T("hata: dpishield %s argüman almaz (verilen: %s)\n", "error: dpishield %s takes no arguments (got: %s)\n"), cmd, strings.Join(args, " "))
			os.Exit(2)
		}
	}
	switch cmd {
	case supervise.GuardCmd:
		runtime.GOMAXPROCS(1) // it only waits on its children: fewer threads, less memory
		os.Exit(supervise.RunGuard(args))
	case "daemon":
		runDaemon(args)
	case "install":
		install(args)
	case "uninstall":
		uninstall(args)
	case "status":
		status()
	case "list":
		list(args)
	case "add":
		add(args)
	case "remove":
		remove(args)
	case "test":
		test(args)
	case "pause", "resume":
		simple(ipc.Request{Cmd: cmd}, map[string]string{"pause": i18n.T("duraklatıldı", "paused"), "resume": i18n.T("sürdürüldü", "resumed")}[cmd])
	case "maint":
		maint(args)
	case "update":
		updateCmd(args)
	case "networks":
		networks()
	case "log":
		logCmd(args)
	case "doctor":
		runDoctor(args)
	case "doh-timing":
		runDoHTiming(args)
	case "dns-path":
		runDNSPath(args)
	case "stop-conflicts":
		stopConflicts()
	case "restart-service":
		// Internal (Windows): started by the service as it stops for a
		// restart (service.restartLater).
		if err := service.RestartService(); err != nil {
			die("%v", err)
		}
	case "report":
		runReport(args)
	case "selftest":
		selfTest()
	case "lab":
		runLab(args)
	case "ui":
		runUI(args)
	case "config-import":
		// The elevated half of a settings save on Windows (internal/ui saveElevated).
		if len(args) != 1 {
			die(i18n.T("kullanım: dpishield config-import DOSYA", "usage: dpishield config-import FILE"))
		}
		p := paths.Default()
		if p.System { // settings saved before the first install: the folder is not there yet
			if err := sysx.SecureDir(p.Support); err != nil {
				die("%v", err)
			}
		}
		if err := ui.ImportConfig(p.Config, args[0]); err != nil {
			die("%v", err)
		}
	case "lang":
		// The language the texts are in, for the emergency brake scripts.
		fmt.Println(i18n.Lang())
	case "version", "--version", "-v":
		// The second word is the version and stays so: install reads it from
		// the copy that is already there (installedVersion).
		build := ""
		if b := version.Build(); b != "" {
			build = i18n.T(", derleme ", ", build ") + b
		}
		fmt.Printf(i18n.T("dpishield %s (%s/%s, yardımcı programlar gömülü: %s%s)\n", "dpishield %s (%s/%s, helper binaries embedded: %s%s)\n"),
			daemon.Version, runtime.GOOS, runtime.GOARCH, map[bool]string{true: i18n.T("evet", "true"), false: i18n.T("hayır", "false")}[embedded.Embedded()], build)
	case "help", "--help", "-h":
		fmt.Print(usage())
	default:
		fmt.Fprintf(os.Stderr, i18n.T("bilinmeyen komut %q\n\n%s", "unknown command %q\n\n%s"), cmd, usage())
		os.Exit(2)
	}
}

func die(format string, a ...any) {
	fmt.Fprintf(os.Stderr, i18n.T("hata: ", "error: ")+format+"\n", a...)
	os.Exit(1)
}

// parseFlags parses a command's flags. The flag package's errors and usage
// are English; this prints them in the user's language: the usage and exit 0
// for -h, the error, the usage and exit 2 for a bad flag.
func parseFlags(fs *flag.FlagSet, args []string) {
	fs.SetOutput(io.Discard)
	err := fs.Parse(args)
	if err == nil {
		return
	}
	if errors.Is(err, flag.ErrHelp) {
		printFlags(os.Stdout, fs)
		os.Exit(0)
	}
	fmt.Fprintln(os.Stderr, i18n.T("hata: ", "error: ")+flagError(err))
	printFlags(os.Stderr, fs)
	os.Exit(2)
}

// noWords refuses what follows the flags of a command that takes nothing
// else. The flag package stops reading at the first word that is not a flag,
// so `list home --all` printed one network, `log 100` fifty events and
// `daemon x --for 2m` ran without its time limit, none with a word about
// what had been dropped.
func noWords(fs *flag.FlagSet) {
	if fs.NArg() == 0 {
		return
	}
	fmt.Fprintf(os.Stderr, i18n.T("hata: dpishield %s argüman almaz (verilen: %s)\n", "error: dpishield %s takes no arguments (got: %s)\n"), fs.Name(), strings.Join(fs.Args(), " "))
	os.Exit(2)
}

var badValueRE = regexp.MustCompile(`^invalid (?:boolean )?value ("[^"]*") for (?:flag )?(-\S+): `)

// flagError says what the flag package's error says.
func flagError(err error) string {
	msg := err.Error()
	for _, p := range []struct{ en, tr string }{
		{"flag provided but not defined: ", "tanımsız seçenek: "},
		{"flag needs an argument: ", "seçenek bir değer ister: "},
		{"bad flag syntax: ", "hatalı seçenek: "},
	} {
		if rest, ok := strings.CutPrefix(msg, p.en); ok {
			return i18n.T(p.tr, p.en) + rest
		}
	}
	if m := badValueRE.FindStringSubmatch(msg); m != nil {
		return fmt.Sprintf(i18n.T("%s için geçersiz değer: %s", "invalid value %[2]s for %[1]s"), m[2], m[1])
	}
	return msg
}

// printFlags is the command's usage: its flags with their help texts.
func printFlags(w io.Writer, fs *flag.FlagSet) {
	fmt.Fprintf(w, i18n.T("kullanım: dpishield %s [seçenekler]\n", "usage: dpishield %s [options]\n"), fs.Name())
	types := map[string]string{"duration": i18n.T("süre", "duration"), "int": i18n.T("sayı", "int"), "string": i18n.T("metin", "string")}
	fs.VisitAll(func(f *flag.Flag) {
		typ, usage := flag.UnquoteUsage(f)
		line := "  -" + f.Name
		if t := types[typ]; t != "" {
			line += " " + t
		} else if typ != "" {
			line += " " + typ
		}
		line += "\n    \t" + usage
		if d := f.DefValue; d != "" && d != "0" && d != "0s" && d != "false" {
			line += fmt.Sprintf(i18n.T(" (varsayılan %s)", " (default %s)"), d)
		}
		fmt.Fprintln(w, line)
	})
}

func self() string {
	exe, err := os.Executable()
	if err != nil {
		die(i18n.T("kendi yolum bulunamadı: %v", "cannot find my own path: %v"), err)
	}
	return exe
}

func runDaemon(args []string) {
	fs := flag.NewFlagSet("daemon", flag.ContinueOnError)
	noTun := fs.Bool("no-tun", false, i18n.T("sistem yakalamasını (TUN) açma; geri kalan her şey çalışır, root gerekmez", "do not capture the system (TUN); everything else runs, no root needed"))
	dur := fs.Duration("for", 0, i18n.T("bu süre sonunda kendini kapat (güvenli deneme)", "stop by itself after this long (a safe trial)"))
	logFile := fs.String("log-file", "", i18n.T("günlük dosyası (boşsa stderr)", "log file (stderr when empty)"))
	verbose := fs.Bool("v", false, i18n.T("ayrıntılı günlük", "verbose log"))
	testPort := fs.Int("test-port", 0, i18n.T("geliştirme: TUN yerine bu loopback portunda aynı kurallarla bir proxy aç (root gerekmez)", "development: a proxy with the same rules on this loopback port instead of the TUN (no root needed)"))
	parseFlags(fs, args)
	noWords(fs)

	var w io.Writer = os.Stderr
	var logFiles []string
	if *logFile != "" {
		logFiles = []string{*logFile, *logFile + ".1"}
		if runtime.GOOS == "darwin" {
			logFiles = append(logFiles, "/var/log/dpishield.crash.log") // = launchd.CrashLog (that package is macOS only)
		}
		rot, err := logx.Open(*logFile, 5<<20)
		if err != nil {
			die(i18n.T("günlük dosyası: %v", "log file: %v"), err)
		}
		// The older generation and launchd's own file were written the same
		// way; the file just opened is done by Open.
		for _, f := range logFiles[1:] {
			logx.Private(f)
			// launchd only ever adds to its file: a service that crashes at
			// every start would fill the disk with it.
			if fi, err := os.Stat(f); err == nil && fi.Size() > 5<<20 {
				_ = os.Truncate(f, 0)
			}
		}
		defer rot.Close()
		w = rot
	}
	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(w, &slog.HandlerOptions{Level: level}))

	if !sysx.IsRoot() && !*noTun && *testPort == 0 {
		die(i18n.T("TUN için root gerekir: %s ile dpishield daemon ... (root'suz denemek için --no-tun)", "the TUN needs root: dpishield daemon ... with %s (--no-tun to try without root)"), sysx.AdminHint())
	}
	p := paths.Default()
	cfg, err := config.Load(p.Config)
	configErr := ""
	if err != nil {
		// A broken override file must not turn into a boot-time crash loop.
		// It must not pass unseen either: every setting is back on its
		// default, and only this line used to say so.
		log.Error("config ignored, using defaults", "err", err)
		cfg, configErr = config.Default(), err.Error()
	}
	for _, w := range cfg.Warnings {
		log.Warn("config", "note", w)
	}
	if service.Supervised() {
		service.EnsureLoginAgent(p)
		service.RefreshJob(p)
		if p.System && sysx.IsRoot() {
			keepBrake(p)
		}
	}
	// A machine-wide SSL_CERT_FILE or SSL_CERT_DIR (set for some other
	// program, and inherited by every service on Windows) replaces the
	// system's certificates in sing-box: its DoH then fails with "unknown
	// authority" and all DNS with it. The service trusts the system's
	// certificates and nothing else.
	for _, k := range []string{"SSL_CERT_FILE", "SSL_CERT_DIR"} {
		_ = os.Unsetenv(k)
	}
	daemon.TuneRuntime()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// macOS: the app thrown into the Trash leaves this service running.
	// It asks whether it should go too, and on a yes shuts down the way it
	// always does (the resolver given back) and then removes itself.
	var removeSelf atomic.Bool
	var onState func(string)
	if service.Supervised() {
		go func() {
			if service.WatchApp(ctx, p, log) {
				removeSelf.Store(true)
				stop()
			}
		}()
		// A hidden icon comes back while DPIShield is in an error.
		onState = service.IconOnTrouble(ctx, p, log)
	}
	trial := *dur > 0 && !service.Supervised()
	var worked atomic.Bool // the trial, up to its end
	if trial {
		onState = func(s string) {
			if s != "stopped" {
				worked.Store(s == daemon.StateActive)
			}
		}
	}
	body := func(ctx context.Context) error {
		err := daemon.New(cfg, p, self(), log).Run(ctx, daemon.Options{
			NoTun: *noTun, MaxRuntime: *dur, TestPort: *testPort, LogFiles: logFiles, Supervised: service.Supervised(), ConfigErr: configErr, OnState: onState,
		})
		// Stopped (the emergency brake, Stop, a restart): an error that
		// was waiting to bring the icon back is over too.
		if onState != nil {
			onState("stopped")
		}
		return err
	}
	// On Windows, when the Service Control Manager started us, service.Run
	// reports to it and turns Stop/Shutdown into the end of ctx.
	service.IsRestart = func(err error) bool { return errors.Is(err, daemon.ErrRestart) }
	if err := service.Run(ctx, body); err != nil {
		if errors.Is(err, daemon.ErrRestart) {
			log.Info("daemon stopped for restart")
			os.Exit(75) // non-zero: launchd starts it again (the SCM saw service.Run end in error)
		}
		log.Error("daemon stopped", "err", err)
		die("%v", err)
	}
	if trial {
		service.AfterTrial(p)
		// Its log names sites and nothing would remove it later. It stays for
		// a support report when the trial did not work, or when the emergency
		// brake ended it.
		if *logFile != "" && worked.Load() && ctx.Err() == nil {
			_ = w.(io.Closer).Close()
			_, _ = os.Remove(*logFile), os.Remove(*logFile+".1")
		}
	}
	if removeSelf.Load() {
		log.Info("the app was removed and the user said the service should go too: removing the service")
		service.RemoveSelf(p)
	}
}

func install(args []string) {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	downgrade := fs.Bool("downgrade", false, i18n.T("kurulu sürüm daha yeniyse de bu kopyayı kur", "install this copy even when the installed version is newer"))
	// The menu bar app's Install button (macOS): the app carries this
	// program inside it and runs it under the administrator prompt.
	app := fs.String("app", "", i18n.T("kurulumu isteyen uygulama paketi (uygulamanın Kur düğmesi verir)", "the app bundle that asked for the install (given by the app's Install button)"))
	uid := fs.Int("uid", 0, i18n.T("o uygulamayı çalıştıran kullanıcı", "the user that app runs as"))
	parseFlags(fs, args)
	noWords(fs)
	if !embedded.Embedded() {
		die(i18n.T("bu derleme yardımcı ikili dosyaları içermiyor; kurulum için scripts/build.sh ile üretilen dist/dpishield kullanın", "this build does not embed the helper binaries; install the dist/dpishield that scripts/build.sh produces"))
	}
	p := paths.Default()
	// An older copy (a download folder from last month, opened again) would
	// quietly put an old version over a newer one that updated itself.
	if have := installedVersion(p.Installed); !*downgrade && update.Compare(have, daemon.Version) > 0 {
		die(i18n.T("kurulu sürüm (%s) bu kopyadan (%s) daha yeni; hiçbir şey değiştirilmedi.\nEski sürümü yine de kurmak için: dpishield install --downgrade",
			"the installed version (%s) is newer than this copy (%s); nothing was changed.\nTo install the older version anyway: dpishield install --downgrade"), have, daemon.Version)
	}
	// Before anything is replaced: a copy whose helpers do not work here
	// would take a working install's place and leave nothing to go back to.
	if sysx.IsRoot() {
		// A minute and more when antivirus scans the helpers first: say what
		// is going on.
		fmt.Println(i18n.T("yardımcı programlar denetleniyor…", "checking the helper programs…"))
		switch err := runSelfCheck(io.Discard); {
		case errors.Is(err, selfcheck.ErrBroken):
			die(i18n.T("hiçbir şey değiştirilmedi: %v", "nothing was changed: %v"), err)
		case err != nil:
			// The check itself could not be done. That says nothing against
			// this copy, and another download would not change it.
			die(i18n.T("yardımcı programlar denetlenemedi, hiçbir şey değiştirilmedi: %v\n(disk dolu olabilir ya da bir güvenlik programı dosyaları tutuyor olabilir; biraz sonra yeniden deneyin)",
				"the helper programs could not be checked; nothing was changed: %v\n(the disk may be full, or a security program may be holding the files; try again in a moment)"), err)
		}
	}
	if err := service.Install(p, self()); err != nil {
		die("%v", err)
	}
	keepBrake(p)
	fmt.Println(i18n.T("kuruldu. Durum için: dpishield status   ·   günlük: ", "installed. State: dpishield status   ·   log: ") + service.LogPath(p))
	trayErr := error(nil)
	if *app != "" {
		trayErr = service.InstallAppFrom(p, *app, *uid)
	} else {
		trayErr = service.InstallTray(p, self())
	}
	switch err := trayErr; {
	case err == nil:
		fmt.Println(service.TrayInstalledText())
	case !errors.Is(err, service.ErrTrayAbsent):
		fmt.Fprintf(os.Stderr, i18n.T("uyarı: %s (servis kuruldu ve çalışıyor): %v\n", "warning: %s (the service is installed and running): %v\n"), service.TrayFailedText(), err)
	}
}

// installedVersion asks the installed program for its version; "" when there
// is none or it does not answer.
func installedVersion(exe string) string {
	if _, err := os.Stat(exe); err != nil {
		return ""
	}
	if sysx.IsRoot() && sysx.TrustedProgram(exe) != nil {
		return "" // not run as administrator; the install replaces it
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "version")
	selfcheck.Hide(cmd)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	if f := strings.Fields(string(out)); len(f) >= 2 && f[0] == "dpishield" && update.Valid(f[1]) {
		return f[1]
	}
	return ""
}

// keepBrake puts the emergency brake into the service's folder. It used to
// exist only in the folder the archive was unpacked into, which people delete
// once the program is installed: on the day the network needed putting back
// there was nothing to run. At every start of the service as well: an update
// replaces the program and the app only, and the script stayed the one of the
// version that was installed by hand, or was not there at all.
func keepBrake(p paths.Set) {
	f := brakePath(p)
	if have, err := os.ReadFile(f); err != nil || !bytes.Equal(have, scripts.Brake) {
		_ = fsx.WriteFile(f, scripts.Brake, 0o755)
	}
	// Windows: a window that is not the installed one (Setup opened by itself)
	// has this copy run as administrator, and looks first at whose file it is
	// (sysx.TrustedProgram). With the folder's administrators-only access it
	// could not look at all, and said that there was no script.
	_ = sysx.SecureExe(f)
}

func brakePath(p paths.Set) string { return filepath.Join(p.Support, scripts.BrakeName) }

func uninstall(args []string) {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	purge := fs.Bool("purge", false, i18n.T("öğrenilen listeleri de sil", "delete the learned lists too"))
	parseFlags(fs, args)
	noWords(fs)
	if err := service.Uninstall(paths.Default(), *purge); err != nil {
		die("%v", err)
	}
	if !*purge {
		b := brakePath(paths.Default())
		if _, err := os.Stat(b); err == nil {
			// Kept on purpose: it is what puts the network back when
			// something else on this computer still holds it.
			fmt.Printf(i18n.T("acil fren yerinde bırakıldı: %s\n", "the emergency brake was left in place: %s\n"), b)
		}
	}
	selfcheck.Sweep(paths.Default().Support, 0)
	fmt.Println(i18n.T("kaldırıldı.", "removed."))
	if service.OutFile != "" {
		// The tray app that would delete this file when it has read it is
		// gone with the rest; it is only read when something failed.
		os.Stdout.Close()
		_ = os.Remove(service.OutFile)
	}
}

// ---- client commands -------------------------------------------------------

func call(req ipc.Request, out any, timeout time.Duration) {
	if err := ipc.Call(paths.Default().Sock, req, out, timeout); err != nil {
		die("%v", err)
	}
}

func simple(req ipc.Request, done string) {
	call(req, nil, 10*time.Second)
	fmt.Println(done)
}

// maintDone is what each maintenance action prints when it went through.
func maintDone(action string) string {
	start := "sudo launchctl kickstart system/com.kelixau.dpishield.daemon"
	if runtime.GOOS == "windows" {
		start = i18n.T("yönetici PowerShell'de Start-Service DPIShield", "Start-Service DPIShield in an administrator PowerShell")
	}
	return map[string]string{
		"clear-logs":      i18n.T("günlükler ve olay kaydı temizlendi", "logs and the event journal cleared"),
		"restart":         i18n.T("servis yeniden başlatılıyor (~10 sn)", "the service is restarting (~10 s)"),
		"shutdown":        i18n.T("servis kapatılıyor; tekrar açmak için: ", "the service is shutting down; to start it again: ") + start,
		"flush-dns":       i18n.T("DNS önbelleği temizlendi", "DNS cache flushed"),
		"retest":          i18n.T("listedeki kayıtlar arka planda yeniden sınanıyor", "the listed entries are being re-tested in the background"),
		"reset-list":      i18n.T("bu ağın otomatik öğrenilen listesi silindi (elle eklenenler kaldı)", "this network's automatically learned list was deleted (manual entries stay)"),
		"reset-all-lists": i18n.T("tüm ağların otomatik öğrenilen listesi silindi (elle eklenenler kaldı)", "every network's automatically learned list was deleted (manual entries stay)"),
		"reconcile":       i18n.T("yakalama yeniden değerlendiriliyor", "the capture is being re-evaluated"),
		"warp-on":         i18n.T("Cloudflare WARP proxy kipine alındı ve son motor olarak eklendi; servis yeniden başlıyor", "Cloudflare WARP was put in proxy mode and added as the last engine; the service is restarting"),
		"warp-off":        i18n.T("WARP motoru kaldırıldı ve WARP eski kipine alındı; servis yeniden başlıyor", "the WARP engine was removed and WARP was put back in its earlier mode; the service is restarting"),
		"ech-on":          i18n.T("ECH açıldı; servis yeniden başlıyor (~10 sn)", "ECH is on; the service is restarting (~10 s)"),
		"ech-off":         i18n.T("ECH kapatıldı; servis yeniden başlıyor (~10 sn)", "ECH is off; the service is restarting (~10 s)"),
	}[action]
}

func maint(args []string) {
	var done string
	var ok bool
	if len(args) == 1 {
		done = maintDone(args[0])
		ok = done != ""
	}
	if !ok {
		die(i18n.T("kullanım: ", "usage: ") + "dpishield maint " + strings.Join(ipc.MaintActions, " | "))
	}
	if !strings.HasPrefix(args[0], "warp-") {
		call(ipc.Request{Cmd: "maint", Action: args[0]}, nil, 20*time.Second)
		fmt.Println(done)
		return
	}
	// The service waits for WARP to connect. Its warning is that WARP was not
	// put back in its own mode: the engine is out all the same.
	var r struct {
		Warning string `json:"warning"`
	}
	call(ipc.Request{Cmd: "maint", Action: args[0]}, &r, 75*time.Second)
	if r.Warning != "" {
		done = i18n.T("WARP motoru kaldırıldı; servis yeniden başlıyor. ", "the WARP engine was removed; the service is restarting. ") + r.Warning
	}
	fmt.Println(done)
}

func updateCmd(args []string) {
	action := "check"
	if len(args) == 1 && (args[0] == "install" || args[0] == "skip" || args[0] == "check") {
		action = args[0]
	} else if len(args) != 0 {
		die(i18n.T("kullanım: ", "usage: ") + "dpishield update [" + strings.Join(ipc.UpdateActions, " | ") + "]")
	}
	var u daemon.UpdateStatus
	call(ipc.Request{Cmd: "update", Action: action}, &u, 45*time.Second)
	switch {
	case action == "install":
		fmt.Printf(i18n.T("%s indiriliyor ve kuruluyor; servis birazdan yeniden başlayacak. Başlamazsa nedeni: dpishield log\n", "downloading and installing %s; the service restarts shortly. If it does not, see why with: dpishield log\n"), u.Latest)
	case action == "skip" && u.Latest == "":
		// Nothing newer is known: nothing was skipped (see daemon's request).
		fmt.Printf(i18n.T("dpishield %s güncel\n", "dpishield %s is up to date\n"), u.Current)
	case action == "skip":
		fmt.Println(i18n.T("bu sürüm bir daha duyurulmayacak", "this version will not be announced again"))
	case u.Error != "":
		die(i18n.T("güncelleme denetlenemedi: %s", "the update check failed: %s"), u.Error)
	case u.Latest == "":
		fmt.Printf(i18n.T("dpishield %s güncel\n", "dpishield %s is up to date\n"), u.Current)
	default:
		fmt.Printf(i18n.T("yeni sürüm: %s (kurulu %s)\n  %s\n", "new version: %s (installed %s)\n  %s\n"), u.Latest, u.Current, u.URL)
		switch {
		case !u.Supported:
			fmt.Println(i18n.T("  bu kurulum kendini güncelleyemiyor; yeni sürümü elle kurun", "  this install cannot update itself; install the new version by hand"))
		default:
			fmt.Println(i18n.T("  kurmak için: dpishield update install", "  to install it: dpishield update install"))
		}
	}
}

func stateLabel(state string) string {
	return map[string]string{
		daemon.StateActive:   i18n.T("AKTİF", "ACTIVE"),
		daemon.StateStandby:  i18n.T("BEKLEMEDE", "STANDBY"),
		daemon.StatePaused:   i18n.T("DURAKLATILDI", "PAUSED"),
		daemon.StateOffline:  i18n.T("ÇEVRİMDIŞI", "OFFLINE"),
		daemon.StateError:    i18n.T("HATA", "ERROR"),
		daemon.StateStarting: i18n.T("BAŞLIYOR", "STARTING"),
	}[state]
}

// verdictLabel is a test verdict (verdict.Kind's name) as `test` prints it.
func verdictLabel(v string) string {
	if l := map[string]string{
		"clean":       i18n.T("ENGEL YOK", "CLEAN"),
		"blocked":     i18n.T("ENGELLİ", "BLOCKED"),
		"unfixed":     i18n.T("ENGELLİ, HİÇBİR MOTOR AÇAMIYOR", "UNFIXED"),
		"unreachable": i18n.T("ULAŞILAMIYOR", "UNREACHABLE"),
		"unknown":     i18n.T("BELİRSİZ", "UNKNOWN"),
		"suspect":     i18n.T("ŞÜPHELİ", "SUSPECT"),
	}[v]; l != "" {
		return l
	}
	return strings.ToUpper(v)
}

// sourceLabel is a list entry's source as `list` prints it.
func sourceLabel(s string) string {
	switch s {
	case "auto":
		return i18n.T("otomatik", "auto")
	case "manual":
		return i18n.T("elle", "manual")
	}
	return s
}

func status() {
	var s daemon.Status
	call(ipc.Request{Cmd: "status"}, &s, 10*time.Second)
	ver := s.Version
	if s.Build != "" {
		ver += " (" + s.Build + ")"
	}
	fmt.Printf(i18n.T("dpishield %s · pid %d · çalışma süresi %s\n", "dpishield %s · pid %d · up %s\n"), ver, s.PID, s.Uptime)
	st := stateLabel(s.State)
	if st == "" {
		st = s.State
	}
	line := st
	if s.SingBoxPID > 0 {
		line += fmt.Sprintf(" — sing-box pid %d", s.SingBoxPID)
	}
	if s.Detail != "" {
		line += " — " + s.Detail
	}
	fmt.Printf(i18n.T("Durum:     %s\n", "State:     %s\n"), line)
	label := s.Network.Label
	if label == "" {
		label = i18n.T("(henüz belirlenmedi)", "(not identified yet)")
	}
	fmt.Printf(i18n.T("Ağ:        %s [%s]\n", "Network:   %s [%s]\n"), label, s.Network.Key)
	fmt.Printf(i18n.T("Liste:     %d kayıt\n", "List:      %d entries\n"), s.Entries)
	fmt.Printf(i18n.T("Açık:      %d alan adı (art arda direkt açıldı; hafif yoldan geçer, bellekte tutulur)\n",
		"Open:      %d names (opened directly several times in a row; take the light path, kept in memory)\n"), s.Open)
	fmt.Printf(i18n.T("Motorlar:  %s\n", "Engines:   %s\n"), strings.Join(s.Engines, " > "))
	o := s.Observer
	fmt.Printf(i18n.T("Gözlemci:  %d bağlantı: %d direkt, %d motorla açıldı, %d gözlenmeden geçti\n",
		"Observer:  %d connections: %d direct, %d opened by an engine, %d passed unobserved\n"),
		o.Conns, o.Direct, o.Fallback+o.Listed, o.Passthrough)
	if u := s.Update; u != nil && u.Latest != "" && !u.Skipped {
		fmt.Printf(i18n.T("Güncelleme: %s hazır (dpishield update)\n", "Update:    %s is out (dpishield update)\n"), u.Latest)
	}
	for _, f := range s.Findings {
		if f.Severity != audit.Info {
			fmt.Printf(i18n.T("Denetim:   [%s] %s\n", "Audit:     [%s] %s\n"), f.Code, f.Title)
		}
	}
}

func list(args []string) {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	all := fs.Bool("all", false, i18n.T("bütün ağlar", "every network"))
	parseFlags(fs, args)
	noWords(fs)
	var r daemon.ListResult
	call(ipc.Request{Cmd: "list", All: *all}, &r, 10*time.Second)
	if len(r.Networks) == 0 {
		fmt.Println(i18n.T("(liste yok)", "(no list)"))
		return
	}
	for _, n := range r.Networks {
		cur := ""
		if n.Current {
			cur = i18n.T(" (şu anki)", " (current)")
		}
		fmt.Printf(i18n.T("Ağ: %s [%s]%s\n", "Network: %s [%s]%s\n"), n.Label, n.Key, cur)
		tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, i18n.T("ALAN ADI\tMOTOR\tKAYNAK\tEKLENDİ", "DOMAIN\tENGINE\tSOURCE\tADDED"))
		for _, e := range n.Entries {
			eng := e.Engine
			if eng == "" {
				eng = i18n.T("(ilk motor)", "(first engine)")
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", e.Domain, eng, sourceLabel(e.Source), e.Added.Local().Format("2006-01-02 15:04"))
		}
		tw.Flush()
		fmt.Println()
	}
}

func add(args []string) {
	if len(args) < 1 || len(args) > 2 {
		die(i18n.T("kullanım: dpishield add <alan-adı> [motor]", "usage: dpishield add <domain> [engine]"))
	}
	req := ipc.Request{Cmd: "add", Domain: args[0]}
	if len(args) == 2 {
		req.Engine = args[1]
	}
	var r struct {
		Added  bool   `json:"added"`
		Domain string `json:"domain"`
	}
	call(req, &r, 10*time.Second)
	if r.Added {
		fmt.Printf(i18n.T("eklendi: %s\n", "added: %s\n"), r.Domain)
	} else {
		fmt.Printf(i18n.T("zaten kapsanıyor: %s\n", "already covered: %s\n"), r.Domain)
	}
}

func remove(args []string) {
	if len(args) != 1 {
		die(i18n.T("kullanım: dpishield remove <alan-adı>", "usage: dpishield remove <domain>"))
	}
	simple(ipc.Request{Cmd: "remove", Domain: args[0]}, i18n.T("çıkarıldı: ", "removed: ")+args[0])
}

func test(args []string) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	all := fs.Bool("all", false, i18n.T("bütün motorları dene", "try every engine"))
	// Allow the host before or after the flag.
	var host string
	var rest []string
	for _, a := range args {
		switch {
		case strings.HasPrefix(a, "-"):
			rest = append(rest, a)
		case host == "":
			host = a
		default:
			die(i18n.T("tek bir host verilebilir (%q fazla): dpishield test <host> [--all]", "one host only (%q is extra): dpishield test <host> [--all]"), a)
		}
	}
	parseFlags(fs, rest)
	if host == "" {
		die(i18n.T("kullanım: ", "usage: ") + "dpishield test <host> [--all]")
	}
	var r daemon.TestResult
	call(ipc.Request{Cmd: "test", Host: host, All: *all}, &r, 3*time.Minute)
	fmt.Printf("%s → %s", r.Host, verdictLabel(r.Verdict))
	if r.Engine != "" {
		fmt.Printf(i18n.T(" (motor: %s)", " (engine: %s)"), r.Engine)
	}
	fmt.Println()
	for i, d := range r.Direct {
		fmt.Printf(i18n.T("  direkt #%d:  %s\n", "  direct #%d:  %s\n"), i+1, d)
	}
	if r.Control != "" {
		fmt.Printf(i18n.T("  kontrol (nötr SNI): %s\n", "  control (neutral SNI): %s\n"), r.Control)
	}
	// In the ladder's order, as the daemon reports it; any others by name.
	names := make([]string, 0, len(r.Engines))
	seen := map[string]bool{}
	for _, n := range r.Order {
		if _, ok := r.Engines[n]; ok && !seen[n] {
			names, seen[n] = append(names, n), true
		}
	}
	var others []string
	for n := range r.Engines {
		if !seen[n] {
			others = append(others, n)
		}
	}
	sort.Strings(others)
	for _, name := range append(names, others...) {
		fmt.Printf(i18n.T("  motor %-8s %s\n", "  engine %-8s %s\n"), name+":", r.Engines[name])
	}
}

func networks() {
	var ns []store.NetworkInfo
	call(ipc.Request{Cmd: "networks"}, &ns, 10*time.Second)
	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, i18n.T("AĞ\tANAHTAR\tKAYIT\tSON GÖRÜLME", "NETWORK\tKEY\tENTRIES\tLAST SEEN"))
	for _, n := range ns {
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\n", n.Label, n.Key, n.Entries, n.Seen.Local().Format("2006-01-02 15:04"))
	}
	tw.Flush()
}

func logCmd(args []string) {
	fs := flag.NewFlagSet("log", flag.ContinueOnError)
	n := fs.Int("n", 50, i18n.T("kaç olay", "how many events"))
	parseFlags(fs, args)
	noWords(fs)
	var js []daemon.JournalEntry
	call(ipc.Request{Cmd: "log", N: *n}, &js, 10*time.Second)
	for _, j := range js {
		fmt.Printf("%s  %-9s %-28s %s\n", j.Time.Local().Format("15:04:05"), j.Kind, j.Subject, j.Detail)
	}
}

// stopConflicts stops GoodbyeDPI and zapret (the apps' button, through
// the permission prompt).
func stopConflicts() {
	done, err := service.StopConflicts()
	for _, d := range done {
		fmt.Println(i18n.T("durduruldu: ", "stopped: ") + d)
	}
	if err != nil {
		die("%v", err)
	}
	if len(done) == 0 {
		fmt.Println(i18n.T("GoodbyeDPI ya da zapret çalışmıyor.", "Neither GoodbyeDPI nor zapret is running."))
	}
}

func runDoctor(args []string) {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, i18n.T("sonuçları JSON olarak yaz (uygulamalar için)", "print the results as JSON (for the apps)"))
	parseFlags(fs, args)
	noWords(fs)
	checks := doctor.Run(paths.Default())
	if *asJSON {
		_ = json.NewEncoder(os.Stdout).Encode(checks)
		return
	}
	bad := 0
	for _, c := range checks {
		mark := "✓"
		if !c.OK {
			mark = "✗"
			if c.Info {
				mark = "·"
			} else {
				bad++
			}
		}
		fmt.Printf("%s %-26s %s\n", mark, c.Name, c.Detail)
	}
	if bad > 0 {
		os.Exit(1)
	}
}

func runLab(args []string) {
	fs := flag.NewFlagSet("lab", flag.ContinueOnError)
	force := fs.Bool("force", false, i18n.T("VPN açık olsa da ölç", "measure even with a VPN on"))
	parseFlags(fs, args)
	hosts := fs.Args()
	if len(hosts) == 0 {
		hosts = []string{"discord.com", "gateway.discord.gg", "roblox.com", "www.google.com"}
	}
	bins, err := embedded.Prepare(embedded.ToolDir(paths.Default().Bin))
	if err != nil {
		die("%v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := lab.Run(ctx, lab.Options{Hosts: hosts, Bins: bins, Self: self(), Out: os.Stdout, Force: *force}); err != nil {
		die("%v", err)
	}
}

// runReport writes the support report (see package report) and says where it
// is and what is in it.
func runReport(args []string) {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	out := fs.String("o", "", i18n.T("yazılacak dosya (boşsa masaüstünde "+report.Name()+")", "the file to write (default: "+report.Name()+" on the desktop)"))
	parseFlags(fs, args)
	if fs.NArg() != 0 {
		die(i18n.T("kullanım: ", "usage: ") + "dpishield report [-o " + i18n.T("DOSYA", "FILE") + "]")
	}
	file := *out
	if file == "" {
		file = filepath.Join(report.Dir(), report.Name())
	}
	p := paths.Default()
	logs := []string{service.LogPath(p), service.LogPath(p) + ".1"}
	if runtime.GOOS == "darwin" {
		logs = append(logs, "/var/log/dpishield.crash.log", "/var/log/dpishield-deneme.log") // the last: the app's trial
	}
	if runtime.GOOS == "windows" {
		// The five-minute trial's log, beside the program in the unpacked folder.
		logs = append(logs, filepath.Join(filepath.Dir(self()), "deneme.log"))
	}
	fmt.Println(i18n.T("rapor hazırlanıyor (bir dakika sürebilir)…", "collecting the report (this can take a minute)…"))
	got, err := report.Write(context.Background(), file, self(), logs)
	if err != nil {
		die("%v", err)
	}
	fmt.Printf(i18n.T("rapor yazıldı: %s\n\n%s\n", "report written: %s\n\n%s\n"), got, report.Warning())
}

// selfTest checks, without touching the network or the installed service,
// that this build's helper programs start on this machine and that its
// sing-box accepts the configurations its daemon writes. The updater runs it
// on a downloaded version before that version replaces the installed one, and
// install runs it before it replaces anything.
func selfTest() {
	err := runSelfCheck(os.Stdout)
	if err == nil {
		fmt.Println(i18n.T("öz denetim tamam", "self test passed"))
		return
	}
	fmt.Fprintf(os.Stderr, i18n.T("hata: ", "error: ")+"%v\n", err)
	if errors.Is(err, selfcheck.ErrBroken) {
		os.Exit(update.SelfTestVerdict) // a verdict; anything else may pass (see update.Probe)
	}
	os.Exit(1)
}

// runSelfCheck extracts the helpers for the check into the install directory
// when this runs with administrator rights (the updater, install): what an
// elevated process executes must not sit where another user can replace it.
// Otherwise the temporary directory does.
func runSelfCheck(out io.Writer) error {
	base := os.TempDir()
	if sysx.IsRoot() {
		base = paths.Default().Support
		if err := sysx.SecureDir(base); err != nil {
			return fmt.Errorf("lock down %s: %w", base, err)
		}
		if err := os.MkdirAll(base, 0o755); err != nil {
			return err
		}
	}
	selfcheck.Sweep(base, 10*time.Minute) // what a run that was cut short left behind
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	return selfcheck.Run(ctx, filepath.Join(base, fmt.Sprintf("%s%d", selfcheck.Prefix, os.Getpid())), out)
}
