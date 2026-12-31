package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Shuushi0/AutoDPI/internal/doctor"
	"github.com/Shuushi0/AutoDPI/internal/embedded"
	"github.com/Shuushi0/AutoDPI/internal/i18n"
	"github.com/Shuushi0/AutoDPI/internal/ipc"
	"github.com/Shuushi0/AutoDPI/internal/lab"
	"github.com/Shuushi0/AutoDPI/internal/paths"
	"github.com/Shuushi0/AutoDPI/internal/report"
	"github.com/Shuushi0/AutoDPI/internal/service"
	"github.com/Shuushi0/AutoDPI/internal/sysx"
	"github.com/Shuushi0/AutoDPI/internal/ui"
)

// runUI serves the local settings page on 127.0.0.1 and opens it in the browser.
func runUI(args []string) {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	noOpen := fs.Bool("no-open", false, i18n.T("tarayıcıyı açma, yalnızca adresi yazdır", "do not open the browser, print the address only"))
	withService := fs.Bool("with-service", false, i18n.T("servis durunca bu da kapansın (deneme çalıştırması için)", "stop when the service stops (for a trial run)"))
	idle := fs.Duration("idle", 0, i18n.T("açık sekme kalmayınca kapan; hiçbir sekme bağlanmazsa bu kadar süre sonra (0: hiç)", "stop once no tab is open; if no tab connects, after this long (0: never)"))
	parseFlags(fs, args)
	noWords(fs)

	p := paths.Default()
	srv := ui.New(ui.NewToken(), p.Config, func(req ipc.Request, out any, timeout time.Duration) error {
		return ipc.Call(p.Sock, req, out, timeout)
	}, ui.SaveFile)
	// Starting, the emergency brake and removing, for an installed service.
	// Not for a scratch AUTODPI_HOME: they would act on the installed service,
	// not on that one. Installed is the plist on macOS: the emergency brake
	// takes the job out of launchd, and a page opened after it still offers
	// starting and removing.
	if p.System && (service.Describe() != "" || service.Installed()) {
		srv.Tray = ui.HostActions(p)
	}
	srv.Doctor = func() []ui.Check {
		var out []ui.Check
		for _, c := range doctor.Run(p) {
			out = append(out, ui.Check{Name: c.Name, OK: c.OK, Info: c.Info, Detail: c.Detail})
		}
		return out
	}
	srv.Lab = func(ctx context.Context, host string) (string, error) {
		bins, err := embedded.Prepare(embedded.ToolDir(p.Bin))
		if err != nil {
			return "", err
		}
		var buf bytes.Buffer
		cctx, cancel := context.WithTimeout(ctx, 4*time.Minute)
		defer cancel()
		if err := lab.Run(cctx, lab.Options{Hosts: []string{host}, Bins: bins, Self: self(), Out: &buf}); err != nil {
			return "", err
		}
		return buf.String(), nil
	}
	if runtime.GOOS == "windows" {
		srv.Conflict = func() string { name, _ := sysx.ConflictingTool(); return name }
		srv.StopConflicts = func() error { _, err := service.StopConflicts(); return err }
	}
	// The menu bar app's colored-icon choice lives in its preferences; the
	// page runs as the same user (the app starts it), never under sudo,
	// where it would be root's preferences.
	if runtime.GOOS == "darwin" && os.Geteuid() != 0 {
		srv.Looks = menuBar
		srv.SetLook = setMenuBar
	}
	srv.Report = func(ctx context.Context) (string, error) {
		logs := []string{service.LogPath(p), service.LogPath(p) + ".1"}
		if runtime.GOOS == "windows" {
			logs = append(logs, filepath.Join(filepath.Dir(self()), "deneme.log")) // the trial's, beside the program
		}
		if runtime.GOOS == "darwin" {
			logs = append(logs, "/var/log/dpishield.crash.log", "/var/log/dpishield-deneme.log")
		}
		return report.Write(ctx, filepath.Join(report.Dir(), report.Name()), self(), logs)
	}
	ln, url, err := srv.Listen()
	if err != nil {
		die(i18n.T("arayüz dinlenemedi: %v", "the page cannot listen: %v"), err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() { <-ctx.Done(); ln.Close() }()
	// The macOS app that started this page may quit while the page is open
	// (the icon hidden): the page goes on, and the pipe it wrote its address
	// to is gone. Nothing more is printed then, but a write must not kill it.
	signal.Ignore(syscall.SIGPIPE)
	if *idle > 0 {
		// An open tab holds a request open (ui.Server.hold), hidden or not:
		// once the last one is closed the page stops in a few seconds (time
		// for a reload). Until a tab has held it (the browser still
		// opening), the whole of --idle without a request.
		go func() {
			// At least a millisecond: --idle 3ns made a zero ticker, a panic.
			t := time.NewTicker(max(min(*idle/4, 5*time.Second), time.Millisecond))
			defer t.Stop()
			last := time.Now().Round(0) // the wall clock: the other one stands still in sleep
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					// Just awake: a tab whose request did not survive the sleep
					// gets the time to ask again.
					now := time.Now().Round(0)
					if now.Sub(last) > 10*time.Second {
						srv.Touch()
					}
					last = now
					limit := *idle
					if srv.Held() {
						limit = min(limit, 15*time.Second)
					}
					if srv.IdleFor() > limit {
						stop()
						return
					}
				}
			}
		}()
	}
	if *withService {
		// A trial run opens the page beside a service that lives for five
		// minutes. Left to itself the page's process stayed behind, hidden,
		// until the computer was shut down: "it keeps running after I closed
		// it". It ends once the service it was opened for is gone, however
		// that came about (time up, stopped, its window closed).
		go func() {
			defer stop()
			if !serviceGone(ctx, func() error {
				return ipc.Call(p.Sock, ipc.Request{Cmd: "status"}, nil, 5*time.Second)
			}, 5*time.Second) {
				return
			}
			fmt.Println(i18n.T("Servis durdu; arayüz de kapanıyor.", "The service has stopped; the page stops too."))
		}()
	}

	fmt.Printf(i18n.T("Arayüz: %s\nDurdurmak için Ctrl-C.\n", "Page: %s\nCtrl-C stops it.\n"), url)
	if !*noOpen {
		go openPage(url) // the listener is up already: the browser waits for Serve
	}
	if err := srv.Serve(ln); err != nil {
		die(i18n.T("arayüz: %v", "page: %v"), err)
	}
}

// serviceGone waits until the service is gone and reports true; false when
// ctx ended first. Gone: status says "not running" three times in a row,
// after it had answered at least once, or it never answers for a minute. A
// service that is merely busy, or one this user may not reach, is there.
func serviceGone(ctx context.Context, status func() error, every time.Duration) bool {
	seen, down := false, 0
	started := time.Now()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		switch err := status(); {
		case err == nil || ipc.Kind(err) != ipc.KindDown:
			seen, down = true, 0
		case seen:
			if down++; down >= 3 {
				return true
			}
		case time.Since(started) > 12*every:
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
		}
	}
}

// openPage opens url in the default browser.
func openPage(url string) {
	name, args, stdin := browserCommand(runtime.GOOS, url)
	cmd := exec.Command(name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	// No second way with the address as an argument when this one fails: the
	// address is printed, and the app that started the page opens it itself
	// at the next press.
	_ = cmd.Run()
}

// browserCommand is the program that opens url in the default browser, its
// arguments and what it reads on its standard input. Windows has no
// /usr/bin/open; rundll32 hands the URL to its registered handler (cmd /c
// start would split it at &), by absolute path so PATH cannot substitute it.
// On macOS every user of the computer can read another's command lines (ps),
// and the address carries the page's key: it goes to osascript on its
// standard input, where /usr/bin/open would have shown it to them.
func browserCommand(goos, url string) (name string, args []string, stdin string) {
	if goos == "windows" {
		exe := "rundll32.exe"
		if root := os.Getenv("SystemRoot"); root != "" {
			exe = filepath.Join(root, "System32", exe)
		}
		return exe, []string{"url.dll,FileProtocolHandler", url}, ""
	}
	return "/usr/bin/osascript", []string{"-"}, `open location "` + url + `"`
}

// The macOS app's preferences domain and the keys of its looks (Store.swift
// colorIconKey, stateTextKey, hideSitesKey).
const appDomain = "com.kelixau.dpishield.menubar"

var menuBarKeys = map[string]string{"color": "colorIcon", "text": "stateText", "hide": "hideSites"}

func menuBar() map[string]bool {
	out := map[string]bool{}
	for name, key := range menuBarKeys {
		b, err := exec.Command("/usr/bin/defaults", "read", appDomain, key).Output()
		out[name] = err == nil && strings.TrimSpace(string(b)) == "1"
	}
	return out
}

func setMenuBar(name string, on bool) error {
	key, ok := menuBarKeys[name]
	if !ok {
		return fmt.Errorf("unknown menu bar setting %q", name)
	}
	out, err := exec.Command("/usr/bin/defaults", "write", appDomain, key, "-bool", strconv.FormatBool(on)).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
