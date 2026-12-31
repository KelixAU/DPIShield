// Package winscripts holds checks of the Windows emergency brake script that can run
// on macOS/Linux: file encoding and line endings always, and with PowerShell 7
// available (AUTODPI_PWSH or pwsh on PATH) parsing plus a few behaviours run
// against stubs of the Windows-only commands. PowerShell 7 is not Windows
// PowerShell 5.1: what passes here still needs a run on Windows.
package winscripts

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func pwsh(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("AUTODPI_PWSH"); p != "" {
		return p
	}
	if p, err := exec.LookPath("pwsh"); err == nil {
		return p
	}
	home, _ := os.UserHomeDir()
	if p := filepath.Join(home, ".local/share/powershell-7.7.0/pwsh"); fileExists(p) {
		return p
	}
	t.Skip("no PowerShell 7 here (set AUTODPI_PWSH)")
	return ""
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func runPS(t *testing.T, dir, script, stdin string, env ...string) string {
	t.Helper()
	f := filepath.Join(dir, "harness.ps1")
	if err := os.WriteFile(f, []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(pwsh(t), "-NoProfile", "-File", f)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdin = strings.NewReader(stdin)
	out, _ := cmd.CombinedOutput()
	return string(out)
}

func abs(t *testing.T, name string) string {
	t.Helper()
	p, err := filepath.Abs(name)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// Windows PowerShell 5.1 reads a BOM-less script in the ANSI code page.
func TestEncoding(t *testing.T) {
	for _, f := range []string{"../restore-network.ps1"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		nonASCII := bytes.ContainsFunc(b, func(r rune) bool { return r > 0x7f })
		if nonASCII && !bytes.HasPrefix(b, []byte{0xEF, 0xBB, 0xBF}) {
			t.Errorf("%s has non-ASCII text but no UTF-8 BOM", f)
		}
	}
}

// No parse errors and nothing PowerShell 7 added to the grammar.
func TestScriptsParseWithoutPS7Syntax(t *testing.T) {
	dir := t.TempDir()
	out := runPS(t, dir, `
foreach ($f in $args) {}
foreach ($f in @('`+abs(t, "../restore-network.ps1")+`')) {
  $tok = $null; $err = $null
  $ast = [System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$tok, [ref]$err)
  foreach ($e in $err) { "PARSE-ERROR $f $($e.Extent.StartLineNumber): $($e.Message)" }
  foreach ($k in $tok) { if ($k.Kind -in 'QuestionDot','QuestionLBracket','QuestionQuestion','QuestionQuestionEquals','AndAnd','OrOr') { "PS7-TOKEN $f $($k.Extent.StartLineNumber): $($k.Text)" } }
  if ($ast.FindAll({ $args[0] -is [System.Management.Automation.Language.TernaryExpressionAst] -or $args[0] -is [System.Management.Automation.Language.PipelineChainAst] }, $true).Count) { "PS7-SYNTAX $f" }
}
'done'`, "")
	if !strings.Contains(out, "done") || strings.Contains(out, "PARSE-ERROR") || strings.Contains(out, "PS7-") {
		t.Fatalf("parse check:\n%s", out)
	}
}

// Until the first install any user can make the folder under ProgramData. The
// brake runs as administrator: it takes the language from the settings there
// and runs nothing.
func TestEmergencyBrakeRunsNothingFromTheInstallFolder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in for whoami.exe is a shell script")
	}
	dir := t.TempDir()
	sys := filepath.Join(dir, "sr", "System32")
	pd := filepath.Join(dir, "pd", "DPIShield")
	for _, d := range []string{sys, pd} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.WriteFile(filepath.Join(sys, "whoami.exe"), []byte("#!/bin/sh\necho 'Medium Mandatory Level S-1-16-8192'\n"), 0o755)
	ran := filepath.Join(dir, "ran")
	_ = os.WriteFile(filepath.Join(pd, "autodpi.exe"), []byte("#!/bin/sh\ntouch '"+ran+"'\n"), 0o755)
	src, err := os.ReadFile("../restore-network.ps1")
	if err != nil {
		t.Fatal(err)
	}
	brake := strings.Replace(string(src), "[Environment]::GetFolderPath('CommonApplicationData')", "'"+filepath.Join(dir, "pd")+"'", 1)
	brake = strings.Replace(brake, "[Environment]::SystemDirectory", "'"+sys+"'", 1)
	if err := os.WriteFile(filepath.Join(dir, "restore-network.ps1"), []byte(brake), 0o644); err != nil {
		t.Fatal(err)
	}
	const tr, en = "Hiçbir şey değiştirilmedi", "Nothing was changed"
	for _, c := range []struct{ env, config, want string }{
		{"", `{"language": "tr"}`, tr}, {"", `{"language": "en"}`, en}, {"en", `{"language": "tr"}`, en}, {"tr", "not json", tr},
	} {
		_ = os.WriteFile(filepath.Join(pd, "config.json"), []byte(c.config), 0o644)
		out := runPS(t, dir, "& (Join-Path $PWD 'restore-network.ps1')", "", "AUTODPI_LANG="+c.env)
		if !strings.Contains(out, c.want) {
			t.Errorf("AUTODPI_LANG=%q, settings %s: want %q in\n%s", c.env, c.config, c.want, out)
		}
	}
	if fileExists(ran) {
		t.Fatal("the brake ran the program it found in the install folder")
	}
}

// A service that crashed seconds ago is started again by the service manager
// whatever its recovery settings say by then. The brake found it "Stopped",
// said it was done, and a few seconds later the capture was back.
func TestEmergencyBrakeWaitsForAQueuedRestart(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the stand-in for whoami.exe is a shell script")
	}
	dir := t.TempDir()
	sys := filepath.Join(dir, "sr", "System32")
	if err := os.MkdirAll(sys, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(sys, "whoami.exe"), []byte("#!/bin/sh\necho 'Mandatory Label\\High Mandatory Level S-1-16-12288'\n"), 0o755)
	src, err := os.ReadFile("../restore-network.ps1")
	if err != nil {
		t.Fatal(err)
	}
	brake := filepath.Join(dir, "restore-network.ps1")
	if err := os.WriteFile(brake, []byte(strings.Replace(string(src), "[Environment]::SystemDirectory", "'"+sys+"'", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	// %s: how the last run ended. The service is back at the fifth question.
	const world = `
$global:asked = 0; $global:up = $false; $global:stops = 0
function sc.exe { }
function cmd.exe { }
function Get-CimInstance { param($c) if ($c -eq 'Win32_Service') { [pscustomobject]@{ State = 'Stopped'; ExitCode = %s } } }
function Get-Service { $global:asked++; if ($global:asked -eq 5) { $global:up = $true }; [pscustomobject]@{ Status = $(if ($global:up) { 'Running' } else { 'Stopped' }) } }
function Stop-Service { $global:stops++; $global:up = $false }
function Clear-DnsClientCache { }
function Find-NetRoute { }
& '%s'
"UP: $global:up STOPS: $global:stops"`
	for exit, want := range map[string]string{"1067": "UP: False STOPS: 2", "0": "UP: False STOPS: 1"} {
		out := runPS(t, dir, strings.Replace(strings.Replace(world, "%s", exit, 1), "%s", brake, 1), "")
		if !strings.Contains(out, want) {
			t.Errorf("last exit code %s: want %q in\n%s", exit, want, out)
		}
	}
}
