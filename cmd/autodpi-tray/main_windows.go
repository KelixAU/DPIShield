// autodpi-tray is the Windows counterpart of the macOS menu bar app: an icon
// in the notification area that shows the service's state, and on a click a
// window with the same content (see popup_windows.go). It runs per user, at
// sign-in, without administrator rights; the service itself keeps running
// whether or not it does.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"fyne.io/systray"
	"golang.org/x/sys/windows"

	"github.com/Shuushi0/AutoDPI/internal/donate"
	"github.com/Shuushi0/AutoDPI/internal/i18n"
	"github.com/Shuushi0/AutoDPI/internal/ipc"
	"github.com/Shuushi0/AutoDPI/internal/paths"
	"github.com/Shuushi0/AutoDPI/internal/service"
	"github.com/Shuushi0/AutoDPI/internal/sysx"
	"github.com/Shuushi0/AutoDPI/internal/ui"
	"github.com/Shuushi0/AutoDPI/internal/update"
	"github.com/Shuushi0/AutoDPI/internal/version"
)

func main() {
	service.OwnFolders()
	popupURL := flag.String("popup", "", "internal: run the popup window for this URL")
	asWindow := flag.Bool("window", false, "internal: the popup is the setup's ordinary window")
	uninstall := flag.Bool("uninstall", false, "remove DPIShield (what Settings > Apps runs)")
	remove := flag.String("remove", "", "internal: remove DPIShield, as administrator, and write what went wrong to this file")
	purge := flag.Bool("purge", false, "internal: with --remove, everything")
	autostart := flag.Bool("autostart", false, "started at sign-in: stay quiet if the icon was hidden")
	restarted := flag.Bool("restarted", false, "internal: started by the previous icon after an update")
	open := flag.Bool("open", false, "internal: open the window once started (after an install from the folder's copy)")
	tries := flag.Int("tries", 0, "internal: with --restarted, how many copies before this one could not put the icon up")
	problem := flag.Bool("problem", false, "internal: the service started this copy for an error; it leaves once the error is over")
	flag.Parse()
	if *popupURL != "" {
		os.Exit(runPopup(*popupURL, *asWindow))
	}
	if *uninstall {
		os.Exit(runUninstall())
	}
	if *remove != "" {
		os.Exit(runRemove(*remove, *purge))
	}

	// --problem: DPIShield is in an error and the icon was hidden (or closed).
	// The service starts this copy, which shows the icon until the error is
	// over and then leaves; it changes no setting, opens no window, and a
	// copy that runs already is enough.
	if *problem {
		mutex, err := windows.CreateMutex(nil, false, utf16(`Local\DPIShield.Tray`))
		if err != nil { // ERROR_ALREADY_EXISTS among others: an icon is there
			if mutex != 0 {
				windows.CloseHandle(mutex)
			}
			return
		}
		trayMutex = mutex
		defer func() { windows.CloseHandle(trayMutex) }()
		a, err := newApp()
		if err != nil {
			os.Exit(1)
		}
		a.problem.Store(true)
		go a.insist(insistMost) // only leaves
		systray.Run(a.onReady, a.onExit)
		return
	}

	st := loadSettings()
	if *autostart && st.Hidden {
		return // "hide the icon": the service runs on, the icon waits for the Start menu
	}
	if st.Hidden {
		_ = changeSettings(func(s *settings) { s.Hidden = false })
	}
	// A newer copy opened from a downloaded folder while an older DPIShield is
	// installed: its own window, which offers to update (updateFrom). It
	// does not take the installed icon's place: the update replaces that one.
	var upd *folderUpdate
	if !*autostart && !*restarted {
		if self, err := os.Executable(); err == nil {
			upd = updateFrom(self)
		}
	}
	if upd != nil {
		m, err := windows.CreateMutex(nil, false, utf16(`Local\DPIShield.Update`))
		if taken(err) {
			_, _, _ = pAllowSetForeground.Call(asfwAny) // see the same below
			if h := findWindow(setupClass); h != 0 {
				postMessage(h, msgShow) // its window is already open: to the front
			}
			return
		}
		closeM := sync.OnceFunc(func() { windows.CloseHandle(m) })
		defer closeM()
		a, err := newApp()
		if err != nil {
			confirm("DPIShield", i18n.T("Tepsi uygulaması başlatılamadı: ", "The tray app could not start: ")+err.Error())
			os.Exit(1)
		}
		a.upd = upd
		go func() { time.Sleep(700 * time.Millisecond); a.togglePopup() }()
		systray.Run(a.onReady, a.onExit)
		closeM() // DPIShield opened again from here on is a new start, not this one's window
		a.removeOwn()
		return
	}
	// One icon per user session. A second start (the Start menu shortcut while
	// the icon is there) just opens the window of the first.
	mutex, err := windows.CreateMutex(nil, false, utf16(`Local\DPIShield.Tray`))
	if taken(err) && *restarted {
		// The previous icon is closing to make way for this one: wait for it.
		for i := 0; i < 50 && taken(err); i++ {
			if mutex != 0 {
				windows.CloseHandle(mutex)
			}
			time.Sleep(100 * time.Millisecond)
			mutex, err = windows.CreateMutex(nil, false, utf16(`Local\DPIShield.Tray`))
		}
	}
	if taken(err) {
		if !*autostart {
			// Opened by hand: an icon started for an error stays from now on
			// (sent apart from msgShow, which may go to the open window).
			if h := findWindow(signalClass); h != 0 {
				postMessage(h, msgByHand)
			}
			// This start is what the user clicked (the Start menu, the
			// folder), so it may hand the foreground on. Without that the
			// window opened without the focus, and a click outside it did
			// not close it.
			_, _, _ = pAllowSetForeground.Call(asfwAny)
			if h := findWindow(popupClass); h != 0 {
				postMessage(h, msgShow)
			} else if h := findWindow(signalClass); h != 0 {
				postMessage(h, msgShow)
			} else if h := findWindow(setupClass); h != 0 {
				postMessage(h, msgShow)
			}
		}
		return
	}
	trayMutex = mutex
	defer func() { windows.CloseHandle(trayMutex) }()

	a, err := newApp()
	if err != nil {
		confirm("DPIShield", i18n.T("Tepsi uygulaması başlatılamadı: ", "The tray app could not start: ")+err.Error())
		os.Exit(1)
	}
	// The first start after an install from the folder: the setup window is
	// gone and the icon may have landed among the hidden ones. Not after an
	// update from a folder, which has a notification of its own.
	if *open && *restarted && st.Seen == "" {
		go func() {
			time.Sleep(2 * time.Second)
			balloon(i18n.T("DPIShield kuruldu", "DPIShield is installed"),
				i18n.T("Simgesi saatin yanında; görünmüyorsa ^ okuna tıklayın. İndirdiğiniz klasörü silebilirsiniz.", "Its icon is next to the clock; if you cannot see it, click the ^ arrow. You can delete the folder you downloaded."))
		}()
	}
	if (!*autostart && !*restarted) || *open {
		go func() { time.Sleep(700 * time.Millisecond); a.togglePopup() }()
	}
	if !a.inFolder() { // a setup has its window
		go a.insist(*tries)
	}
	systray.Run(a.onReady, a.onExit)
	windows.CloseHandle(trayMutex) // see above
	trayMutex = 0
	a.removeOwn()
}

var trayMutex windows.Handle

// taken reports that another copy holds a single-instance mutex. A copy
// that runs elevated (started from a setup run as administrator) owns a
// mutex an unelevated start may not open: CreateMutex then fails with
// "access denied" instead of "already exists", and this start used to go on
// as a second icon without any mutex.
func taken(err error) bool {
	return errors.Is(err, windows.ERROR_ALREADY_EXISTS) || errors.Is(err, windows.ERROR_ACCESS_DENIED)
}

// settings is the user's own tray state, in %LOCALAPPDATA%\DPIShield.
type settings struct {
	Hidden bool `json:"hidden"` // the icon was hidden; autostart stays quiet
	// Seen is the service version this user last saw; a newer one gets a
	// "updated" notification. Announced is the newest release a notification
	// told them about ("1.0.1", or "1.0.1 failed"), so each is announced once.
	Seen      string `json:"seen,omitempty"`
	Announced string `json:"announced,omitempty"`
	// Opaque: the window without the glass look (the switch on the settings
	// page). Glass is the default where Windows can draw it (canGlass).
	Opaque bool `json:"opaque,omitempty"`
	// HideSites: the names of sites are dots in the events and the list.
	HideSites bool `json:"hide_sites,omitempty"`
	// The star card (starDue): when it asks next (unix seconds) and how many
	// times "Later" was the answer.
	StarNext   int64 `json:"star_next,omitempty"`
	StarLaters int   `json:"star_laters,omitempty"`
}

func settingsPath() string {
	dir, err := os.UserCacheDir()
	if err != nil {
		dir = os.TempDir()
	}
	return filepath.Join(dir, "DPIShield", "tray.json")
}

func loadSettings() settings {
	var s settings
	if b, err := os.ReadFile(settingsPath()); err == nil {
		_ = json.Unmarshal(b, &s)
	}
	return s
}

var settingsMu sync.Mutex

// starred puts the star card off for long.
func starred() error {
	return changeSettings(func(s *settings) { s.StarNext = time.Now().Add(starLong).Unix() })
}

// changeSettings changes the file as it is now, one change at a time: the
// settings page and the status loop both do.
func changeSettings(f func(*settings)) error {
	settingsMu.Lock()
	defer settingsMu.Unlock()
	s := loadSettings()
	f(&s)
	return s.save()
}

func (s settings) save() error {
	p := settingsPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	b, _ := json.Marshal(s)
	return os.WriteFile(p, b, 0o644)
}

type status struct {
	State   string `json:"state"`
	Detail  string `json:"detail"`
	Version string `json:"version"`
	Update  *struct {
		Latest    string `json:"latest"`
		URL       string `json:"url"`
		Skipped   bool   `json:"skipped"`
		Failed    bool   `json:"failed"`
		TakenBack bool   `json:"rolled_back"`
		Supported bool   `json:"supported"`
	} `json:"update"`
}

type app struct {
	lang     string // the language the menu is written in
	sock     string
	miniURL  string
	panelURL string
	pageIdle func() time.Duration // since the page or the window last asked for anything
	self     string               // this program's file
	selfFile os.FileInfo          // what was there at start; an update replaces it
	upd      *folderUpdate        // this is a newer copy from a folder, over an older installed one

	refreshMu sync.Mutex   // one refresh at a time
	busy      atomic.Int32 // setup actions under way (remember)
	toggling  atomic.Bool  // the menu's Pause or Resume is being followed
	updOpen   atomic.Bool  // the update window is open (a.upd)
	removed   atomic.Bool  // DPIShield was removed from this window (removeOwn)
	purged    atomic.Bool  // ... with everything
	problem   atomic.Bool  // started by the service for an error (--problem): leaves once it is over
	up        atomic.Bool  // the icon is there (insist)
	winClass  atomic.Value // string: the class of the window this copy opened last (popupClass, setupClass)

	mu        sync.Mutex
	state     string // daemon state, "unreachable", or "" before the first look
	installed bool   // a service is there, as last drawn

	mOpen, mToggle, mStart, mPanel, mShutdown *systray.MenuItem
}

func newApp() (*app, error) {
	p := paths.Default()
	// No state yet: the first refresh always sets the menu up, also for a
	// service that is not running (the menu starts out as for a running one).
	a := &app{sock: p.Sock}
	if self, err := os.Executable(); err == nil {
		a.self = self
		a.selfFile, _ = os.Stat(self)
		if a.selfFile != nil {
			// Go reads which file this is at the first comparison, not now:
			// made after an update, that would be the new file.
			os.SameFile(a.selfFile, a.selfFile)
		}
	}
	srv := ui.New(ui.NewToken(), p.Config, func(req ipc.Request, out any, to time.Duration) error {
		return ipc.Call(p.Sock, req, out, to)
	}, ui.SaveFile)
	srv.Tray = map[string]func() error{
		"panel": func() error { a.closePopup(); openURL(a.panelURL); return nil },
		"close": func() error { a.closePopup(); return nil },
		"hide":  func() error { a.hideIcon(); return nil },
		"quit": func() error {
			if a.busy.Load() > 0 { // in the middle of an install
				return waitFirst()
			}
			a.quit()
			return nil
		},
		"start-service": a.startService,
		"notes":         a.openNotes,
		"sponsor":       func() error { a.closePopup(); openURL(donate.SponsorsURL); return nil },
		// The cup's button: only the page. The card asks all the same, so a
		// press by mistake does not end it.
		"repo":      func() error { a.closePopup(); openURL(donate.RepoURL); return nil },
		"star":      func() error { a.closePopup(); openURL(donate.RepoURL); return starred() },
		"star-done": starred,
		"star-later": func() error {
			return changeSettings(func(s *settings) {
				s.StarNext, s.StarLaters = time.Now().Add(starWait(s.StarLaters)).Unix(), s.StarLaters+1
			})
		},
		// Setup, from the window (setup_windows.go).
		"install":         a.remember("install", a.install),
		"uninstall":       a.remember("uninstall", func() error { return a.uninstall(false) }),
		"uninstall-purge": a.remember("uninstall-purge", func() error { return a.uninstall(true) }),
		"trial":           a.remember("trial", a.trial),
		"trial-stop":      a.remember("trial-stop", a.stopTrial),
		"trial-install": a.remember("install", func() error { // the trial's card: install now instead of waiting
			if err := a.stopTrial(); err != nil {
				return err
			}
			// The trial is gone by now: "nothing was changed" would not be true.
			if err := a.install(); err != nil {
				if errors.As(err, new(denied)) {
					return errors.New(i18n.T("deneme durduruldu; yönetici izni verilmediği için DPIShield kurulmadı", "the trial was stopped; administrator permission was not given, so DPIShield was not installed"))
				}
				return errors.New(i18n.T("deneme durduruldu, ama DPIShield kurulmadı: ", "the trial was stopped, but DPIShield was not installed: ") + err.Error())
			}
			return nil
		}),
		"brake":   a.remember("brake", a.brake),
		"report":  a.remember("report", a.supportReport),
		"dismiss": func() error { a.setSetupErr(""); return nil },
	}
	srv.Tray["update"] = a.remember("install", a.install) // a newer copy from a folder over the installed one
	srv.TrayState = a.setupState
	// Counted like the setup actions: a copy started for an error must not
	// leave while a permission prompt is out.
	srv.Doctor = func() []ui.Check {
		a.busy.Add(1)
		defer a.busy.Add(-1)
		return a.checks()
	}
	srv.Lab = func(ctx context.Context, host string) (string, error) {
		a.busy.Add(1)
		defer a.busy.Add(-1)
		return a.lab(ctx, host)
	}
	srv.Report = func(context.Context) (string, error) { // one permission prompt at a time, as above
		a.busy.Add(1)
		defer a.busy.Add(-1)
		return a.writeReport()
	}
	srv.Conflict = func() string { name, _ := sysx.ConflictingTool(); return name }
	srv.Proxy = sysx.LeftProxy // this user's setting: the tray runs as them, so no prompt
	srv.ClearProxy = sysx.ClearUserProxy
	srv.Looks = func() map[string]bool {
		s := loadSettings()
		m := map[string]bool{"hide": s.HideSites}
		if canGlass() { // no switch for what this Windows cannot show
			m["glass"] = !s.Opaque
		}
		return m
	}
	srv.SetLook = func(name string, on bool) error {
		if name == "hide" {
			return changeSettings(func(s *settings) { s.HideSites = on })
		}
		if err := changeSettings(func(s *settings) { s.Opaque = !on }); err != nil {
			return err
		}
		// The hidden window waits for the next click for a while
		// (popupLinger); the one opened next has the new look.
		if h := findWindow(popupClass); h != 0 {
			postMessage(h, wmClose)
		}
		return nil
	}
	srv.StopConflicts = func() error { // counted as a setup action: one permission prompt at a time
		a.busy.Add(1)
		defer a.busy.Add(-1)
		return a.stopConflicts()
	}
	ln, url, err := srv.Listen()
	if err != nil {
		return nil, err
	}
	go func() { _ = srv.Serve(ln) }()
	a.panelURL = url
	a.pageIdle = srv.IdleFor
	a.miniURL = strings.Replace(url, "/?t=", "/mini?t=", 1)
	return a, nil
}

const insistMost = 20

// insist starts this program again when the icon did not come up. Explorer is
// at its busiest right after sign-in and may not answer in time; systray asks
// once and then does nothing more. This copy would stay for the whole session
// without an icon and, holding the one-icon lock, keep the Start menu entry
// from opening anything either.
func (a *app) insist(tries int) {
	time.Sleep(15 * time.Second)
	for !a.up.Load() && (a.windowOpen() || a.busy.Load() > 0) {
		time.Sleep(time.Second) // opened by hand: this copy serves the window
	}
	if a.up.Load() {
		return
	}
	if tries < insistMost { // five minutes; from then on the Start menu entry starts it
		windows.CloseHandle(trayMutex)
		_ = exec.Command(a.self, "--autostart", "--restarted", "--tries", strconv.Itoa(tries+1)).Start()
	}
	os.Exit(1)
}

func (a *app) onReady() {
	a.up.Store(true)
	// Not for a copy that updates the installed DPIShield: a second start of
	// the installed icon looks for this window, and found that copy's.
	if a.upd == nil {
		newSignalWindow(a)
	}
	systray.SetTitle("DPIShield")
	systray.SetIcon(trayIcon("unreachable"))
	systray.SetTooltip("DPIShield")
	systray.SetOnTapped(a.togglePopup)

	a.mOpen = systray.AddMenuItem("", "")
	a.mToggle = systray.AddMenuItem("", "")
	a.mStart = systray.AddMenuItem("", "")
	a.mStart.Hide()
	a.mPanel = systray.AddMenuItem("", "")
	systray.AddSeparator()
	a.mShutdown = systray.AddMenuItem("", "")
	a.lang = i18n.Lang()
	a.retitle()

	go a.menuLoop()
	go a.statusLoop()
}

// retitle writes the menu in the current language: at start, and again when
// the language is changed in the settings while the icon is up (it used to
// stay in the old one until the next sign-in).
func (a *app) retitle() {
	set := func(m *systray.MenuItem, title, tip string) {
		m.SetTitle(title)
		m.SetTooltip(tip)
	}
	set(a.mOpen, i18n.T("DPIShield'i aç", "Open DPIShield"), i18n.T("Durum penceresini aç", "Open the status window"))
	a.mu.Lock()
	paused := a.state == "paused"
	a.mu.Unlock()
	if paused {
		set(a.mToggle, i18n.T("Sürdür", "Resume"), i18n.T("Engel aşmayı yeniden aç", "Switch the bypass back on"))
	} else {
		set(a.mToggle, i18n.T("Duraklat", "Pause"), i18n.T("Tüm trafiği serbest bırak (servis açık kalır)", "Let all traffic go (the service stays on)"))
	}
	set(a.mStart, i18n.T("Servisi başlat", "Start the service"), i18n.T("Sistem servisini başlatır (yönetici izni sorulur)", "Starts the system service (asks for administrator permission)"))
	set(a.mPanel, i18n.T("Ayarlar (tarayıcıda)", "Settings (in the browser)"), i18n.T("Ayrıntılı ayarlar ve liste tarayıcıda açılır", "Detailed settings and the list open in the browser"))
	if a.quitOnly() {
		set(a.mShutdown, i18n.T("DPIShield'den çık", "Quit DPIShield"), i18n.T("Simgeyi kapatır", "Closes the icon"))
	} else {
		set(a.mShutdown, i18n.T("Servisi kapat ve çık", "Shut down the service and quit"), i18n.T("Servisi durdurur ve simgeyi kapatır", "Stops the service and closes the icon"))
	}
}

// quitOnly: no service answers, so there is none to shut down, and the last
// menu item only closes the icon (the window's power menu does the same).
func (a *app) quitOnly() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.state == "unreachable" || a.state == "denied"
}

func waitFirst() error {
	return errors.New(i18n.T("önce süren işlem bitsin", "wait for the one under way"))
}

// togglePause is the menu's Pause and Resume. The service applies it in the
// background: the state is followed until it is there, as the window does.
func (a *app) togglePause() {
	if !a.toggling.CompareAndSwap(false, true) {
		return
	}
	defer a.toggling.Store(false)
	state := func() string { a.mu.Lock(); defer a.mu.Unlock(); return a.state }
	cmd := "pause"
	if state() == "paused" {
		cmd = "resume"
	}
	if err := ipc.Call(a.sock, ipc.Request{Cmd: cmd}, nil, 10*time.Second); err != nil {
		confirm("DPIShield", err.Error())
	}
	for range 16 {
		a.refresh()
		if s := state(); (s == "paused") == (cmd == "pause") && s != "starting" {
			return
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func (a *app) onExit() { a.closePopup() }

func (a *app) menuLoop() {
	for {
		select {
		case <-a.mOpen.ClickedCh:
			a.togglePopup()
		case <-a.mToggle.ClickedCh:
			go a.togglePause()
		case <-a.mStart.ClickedCh:
			if err := a.startService(); err != nil {
				confirm("DPIShield", err.Error())
			}
		case <-a.mPanel.ClickedCh:
			openURL(a.panelURL)
		case <-a.mShutdown.ClickedCh:
			if a.quitOnly() {
				if a.busy.Load() > 0 { // in the middle of an install
					confirm("DPIShield", i18n.T("Önce süren işlem bitsin.", "Wait for the one under way."))
					continue
				}
				a.quit()
				continue
			}
			if err := ipc.Call(a.sock, ipc.Request{Cmd: "maint", Action: "shutdown"}, nil, 20*time.Second); err != nil {
				confirm("DPIShield", i18n.T("Servis kapatılamadı: ", "The service did not shut down: ")+err.Error())
				continue
			}
			a.quit()
		}
	}
}

func stateTitle(state string) string {
	return map[string]string{
		"active": i18n.T("Aktif", "Active"), "starting": i18n.T("Başlıyor", "Starting"), "standby": i18n.T("Beklemede", "Standby"),
		"paused": i18n.T("Duraklatıldı", "Paused"), "offline": i18n.T("Çevrimdışı", "Offline"), "error": i18n.T("Hata", "Error"),
		"unreachable": i18n.T("Servis çalışmıyor", "The service is not running"),
		"busy":        i18n.T("Servis yanıt vermiyor", "The service is not answering"),
		"denied":      i18n.T("Servise erişim izni yok", "No permission to reach the service"),
	}[state]
}

// statusLoop keeps the icon current: every five seconds while a page or the
// window is looked at or the service is not simply at work, otherwise every
// half minute, as the macOS app does. Nobody needs more of an icon that says
// "active", and each look reads files on both sides.
func (a *app) statusLoop() {
	for n := 0; ; n++ {
		a.mu.Lock()
		active := a.state == "active"
		a.mu.Unlock()
		if n%6 == 0 || !active || a.pageIdle() < 10*time.Second {
			a.refresh()
		}
		time.Sleep(5 * time.Second)
	}
}

// refresh asks the service for its state and updates the icon and the menu.
func (a *app) refresh() {
	// One at a time: it is called from the status loop, the menu and after a
	// start, and two of them side by side could draw one state while the
	// other had recorded the next (and both wrote a.lang).
	a.refreshMu.Lock()
	defer a.refreshMu.Unlock()
	var st status
	state := "unreachable"
	switch err := ipc.Call(a.sock, ipc.Request{Cmd: "status"}, &st, 5*time.Second); {
	case err == nil && st.State != "":
		state = st.State
	case ipc.Kind(err) == ipc.KindBusy:
		// It runs. "Not running" with a Start button asked for administrator
		// rights to start a service that was already started.
		state = "busy"
	case ipc.Kind(err) == ipc.KindDenied:
		state = "denied"
	}
	// Before the install there is no service to start: say so, and offer
	// nothing that cannot work.
	installed := state != "unreachable" || service.Describe() != ""
	a.mu.Lock()
	changed := state != a.state || installed != a.installed
	a.state, a.installed = state, installed
	a.mu.Unlock()
	// The language may have been changed in the settings meanwhile.
	i18n.Reload()
	if l := i18n.Lang(); l != a.lang {
		a.lang = l
		a.retitle()
	}

	answered := state != "unreachable" && state != "busy" && state != "denied"
	// Started for an error: once the service is working again (not just
	// trying again: "starting"), with the window closed and nothing under
	// way, the icon goes again if it was hidden. If it was not (closed, or
	// this copy got in before the one sign-in starts), it stays.
	if a.problem.Load() && fixedState(state) && !a.windowOpen() && a.busy.Load() == 0 {
		if loadSettings().Hidden {
			a.quit()
			return
		}
		a.problem.Store(false)
	}
	if answered && a.upd == nil { // the installed icon announces updates, not a copy beside it
		a.followUpdate(st)
	}

	tip := "DPIShield: " + stateTitle(state)
	if !installed {
		tip = "DPIShield: " + i18n.T("Kurulu değil", "Not installed")
	}
	if st.Detail != "" {
		tip += "\n" + st.Detail
	}
	if r := []rune(tip); len(r) > 120 { // the notification area cuts tooltips at 127 characters
		tip = string(r[:119]) + "…"
	}
	systray.SetTooltip(tip)
	if !changed {
		return
	}
	a.retitle()
	if !answered {
		systray.SetIcon(trayIcon("unreachable"))
		a.mToggle.Hide()
		if a.quitOnly() {
			a.mShutdown.Enable()
		} else { // busy: it runs, but does not take the request now
			a.mShutdown.Disable()
		}
		if state == "unreachable" && installed && !(a.upd != nil && a.upd.repair) {
			a.mStart.Show() // only where starting it can help
		} else {
			a.mStart.Hide()
		}
		return
	}
	systray.SetIcon(trayIcon(state))
	a.mStart.Hide()
	a.mToggle.Show()
	a.mShutdown.Enable()
	if state == "paused" {
		a.mToggle.SetTitle(i18n.T("Sürdür", "Resume"))
		a.mToggle.SetTooltip(i18n.T("Engel aşmayı yeniden aç", "Switch the bypass back on"))
	} else {
		a.mToggle.SetTitle(i18n.T("Duraklat", "Pause"))
		a.mToggle.SetTooltip(i18n.T("Tüm trafiği serbest bırak (servis açık kalır)", "Let all traffic go (the service stays on)"))
	}
}

// followUpdate tells the user about a new or just installed version, and
// starts the new tray app once an update has replaced this one's file.
func (a *app) followUpdate(st status) {
	if a.selfFile != nil && st.Version != version.Version {
		if fi, err := os.Stat(a.self); err == nil && !os.SameFile(fi, a.selfFile) {
			a.relaunch()
			return
		}
	}
	s := loadSettings()
	if s.StarNext == 0 && st.State == "active" {
		_ = changeSettings(func(now *settings) { now.StarNext = time.Now().Add(starFirst).Unix() })
	}
	changed := false
	if st.Version != "" && st.Version != s.Seen {
		if s.Seen != "" && update.Compare(st.Version, s.Seen) > 0 {
			balloon(i18n.T("DPIShield güncellendi", "DPIShield was updated"), i18n.T("Sürüm "+st.Version+" çalışıyor.", "Version "+st.Version+" is running."))
		}
		s.Seen, changed = st.Version, true
	}
	// A version that was announced and then did not install, or was taken back,
	// is news again: the last word was "DPIShield was updated".
	news := ""
	if u := st.Update; u != nil && u.Latest != "" && !u.Skipped {
		news = u.Latest
		if u.Failed {
			news += " failed"
		}
	}
	if u := st.Update; news != "" && news != s.Announced {
		if u.Failed {
			// Not an invitation to install what could not be installed.
			title := i18n.T("DPIShield "+u.Latest+" kurulamadı", "DPIShield "+u.Latest+" did not install")
			if u.TakenBack {
				title = i18n.T("DPIShield "+u.Latest+" geri alındı", "DPIShield "+u.Latest+" was taken back")
			}
			balloon(title,
				i18n.T("Kurulu sürüm çalışmaya devam ediyor. Ayrıntı DPIShield penceresinde.", "The installed version keeps running. The DPIShield window has the details."))
		} else {
			balloon(i18n.T("DPIShield "+u.Latest+" hazır", "DPIShield "+u.Latest+" is out"),
				i18n.T("Kurmak için DPIShield penceresini açın.", "Open the DPIShield window to install it."))
		}
		s.Announced, changed = news, true
	}
	if changed {
		_ = changeSettings(func(now *settings) { now.Seen, now.Announced = s.Seen, s.Announced })
	}
}

// relaunch hands over to the updated tray app: it frees the one-icon lock,
// starts the new file and closes this icon.
func (a *app) relaunch() {
	// One started for an error leaves instead: --restarted is an ordinary
	// start, which would unhide the icon for good. The updated service
	// brings the new one back if the error goes on.
	if a.problem.Load() {
		a.quit()
		return
	}
	cmd := exec.Command(a.self, "--restarted")
	if err := cmd.Start(); err != nil {
		return
	}
	a.selfFile = nil // once
	windows.CloseHandle(trayMutex)
	trayMutex = 0
	a.quit()
}

// openNotes opens the newer release's page in the browser.
func (a *app) openNotes() error {
	var st status
	if err := ipc.Call(a.sock, ipc.Request{Cmd: "status"}, &st, 5*time.Second); err != nil {
		return err
	}
	if st.Update == nil || st.Update.URL == "" {
		return errors.New(i18n.T("yeni sürüm yok", "there is no newer version"))
	}
	a.closePopup()
	openURL(st.Update.URL)
	return nil
}

// togglePopup opens the window, or closes it when it is open. The window
// lives in its own process; a hidden one is reused while it lingers.
func (a *app) togglePopup() {
	_, _, _ = pAllowSetForeground.Call(asfwAny) // let the popup take the focus our click gave us
	// The installed icon's window has the same class: a copy updating it
	// keeps to its own window, which stays open until it is closed.
	if a.upd != nil {
		if a.updOpen.Swap(true) {
			if h := findWindow(setupClass); h != 0 {
				postMessage(h, msgShow) // to the front
			}
			return
		}
	} else if h := findWindow(a.ownClass()); h != 0 {
		postMessage(h, msgToggle)
		return
	}
	self, err := os.Executable()
	if err != nil {
		return
	}
	args := []string{"--popup", a.miniURL}
	setup := a.setupMode()
	a.winClass.Store(popupClass)
	if setup {
		args = append(args, "--window")
		a.winClass.Store(setupClass)
	}
	cmd := exec.Command(self, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if err := cmd.Start(); err != nil {
		a.updOpen.Store(false)
		return
	}
	go func() {
		_ = cmd.Wait()
		a.updOpen.Store(false)
		if cmd.ProcessState.ExitCode() == exitNoWebView {
			// WebView2 is there but could not start: the browser, as when it is missing.
			openURL(fullPanel(a.miniURL))
		}
		closedAt := setupErrCount()
		// Closing the setup window closes the setup: an icon left behind by
		// a program that was never installed only puzzles. A trial that is
		// running stops by itself all the same. Not when the window could
		// not be made (no WebView2: the page opened in the browser, served
		// by this program), and not in the middle of an install: that one
		// hands over to the installed icon when it is done, and one that
		// failed shows the window again with what went wrong. The same goes
		// for a folder's copy that was the icon until DPIShield was removed
		// from its window.
		if !setup && !a.removed.Load() || cmd.ProcessState.ExitCode() != 0 {
			return
		}
		for a.busy.Load() > 0 {
			time.Sleep(500 * time.Millisecond)
		}
		if !a.setupMode() {
			return
		}
		// Again only for an action that failed after the window was closed
		// (closed during an install, say). One that failed while it was
		// open has been seen: reopening it brought the window back each
		// time it was closed.
		if setupErrCount() > closedAt {
			a.togglePopup()
			return
		}
		a.quit()
	}()
}

// setupMode reports whether this is "DPIShield Setup.exe" from the unpacked
// folder with nothing installed yet: its window is then an ordinary one.
func (a *app) setupMode() bool {
	return a.inFolder() && (service.Describe() == "" || a.upd != nil)
}

// showPopup opens the window, or brings it forward when it is open.
func (a *app) showPopup() {
	if h := findWindow(a.ownClass()); h != 0 {
		_, _, _ = pAllowSetForeground.Call(asfwAny)
		postMessage(h, msgShow)
		return
	}
	a.togglePopup()
}

// ownClass is the class of this copy's window: the installed icon's and a
// setup or update copy's are told apart by it.
func (a *app) ownClass() string {
	if c, ok := a.winClass.Load().(string); ok {
		return c
	}
	if a.setupMode() {
		return setupClass
	}
	return popupClass
}

// fixedState reports whether a state ends an error for the icon started for
// it (the service's troubleOver, for what the tray sees).
func fixedState(state string) bool {
	switch state {
	case "active", "paused", "standby", "offline":
		return true
	}
	return false
}

// windowOpen reports whether this copy's window is on the screen.
func (a *app) windowOpen() bool {
	h := findWindow(a.ownClass())
	if h == 0 {
		return false
	}
	r, _, _ := pIsWindowVisible.Call(uintptr(h))
	return r != 0
}

// openedByHand: DPIShield was opened from the Start menu while this copy ran.
// One started for an error stays from now on, and the icon is no longer
// hidden at sign-in.
func (a *app) openedByHand() {
	if a.problem.Swap(false) {
		if loadSettings().Hidden {
			_ = changeSettings(func(s *settings) { s.Hidden = false })
		}
	}
}

func (a *app) closePopup() {
	if h := findWindow(a.ownClass()); h != 0 {
		postMessage(h, msgHide)
	}
}

// hideIcon removes the icon until the user opens DPIShield from the Start menu:
// sign-in starts this program with --autostart, which then exits at once.
func (a *app) hideIcon() {
	// A setup or update copy only closes: the setting is the installed
	// icon's, which would stay hidden at the next sign-in.
	if !a.inFolder() {
		_ = changeSettings(func(s *settings) { s.Hidden = true })
	}
	a.quit()
}

func (a *app) quit() {
	if h := findWindow(a.ownClass()); h != 0 {
		postMessage(h, wmClose)
	}
	systray.Quit()
}

// startService starts the stopped service through a UAC prompt.
func (a *app) startService() error {
	if err := ui.StartService(); err != nil {
		return err
	}
	go func() { time.Sleep(3 * time.Second); a.refresh() }()
	return nil
}

// A hidden window of its own class, so a second start can find this instance
// and ask it to open its popup.
const signalClass = "DPIShieldTraySignal"

var signalApp *app

// newSignalWindow creates that window and returns once it exists.
func newSignalWindow(a *app) {
	signalApp = a
	done := make(chan struct{})
	go func() {
		// Its own thread with its own message loop: systray's loop runs on the
		// main thread and is not ours to extend.
		runtime.LockOSThread()
		var inst windows.Handle
		_ = windows.GetModuleHandleEx(0, nil, &inst)
		wc := wndClassEx{WndProc: windows.NewCallback(signalProc), Instance: inst, ClassName: utf16(signalClass)}
		wc.Size = uint32(unsafe.Sizeof(wc))
		_, _, _ = pRegisterClassEx.Call(uintptr(unsafe.Pointer(&wc)))
		_, _, _ = pCreateWindowEx.Call(0, uintptr(unsafe.Pointer(utf16(signalClass))), 0, 0, 0, 0, 0, 0, 0, 0, uintptr(inst), 0)
		close(done)
		var m msg
		for {
			if r, _, _ := pGetMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0); int32(r) <= 0 {
				return
			}
			_, _, _ = pDispatchMessage.Call(uintptr(unsafe.Pointer(&m)))
		}
	}()
	<-done
}

func signalProc(hwnd, m, wp, lp uintptr) uintptr {
	if uint32(m) == msgToggle && signalApp != nil {
		go signalApp.togglePopup()
		return 0
	}
	if uint32(m) == msgShow && signalApp != nil {
		go signalApp.showPopup()
		return 0
	}
	if uint32(m) == msgByHand && signalApp != nil {
		signalApp.openedByHand()
		return 0
	}
	if uint32(m) == wmEndSession && wp == 0 {
		// A shutdown that was called off (another program had something to
		// save). systray takes its icon away all the same; it puts it back
		// for Explorer's own message.
		go func() {
			time.Sleep(2 * time.Second) // every window has heard by then
			id, _, _ := pRegisterMessage.Call(uintptr(unsafe.Pointer(utf16("TaskbarCreated"))))
			if h := trayWindow(); h != 0 && id != 0 {
				postMessage(h, uint32(id))
			}
		}()
		return 0
	}
	r, _, _ := pDefWindowProc.Call(hwnd, m, wp, lp)
	return r
}
