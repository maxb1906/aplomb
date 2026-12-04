package posture

import (
	"os/user"
	"strings"

	"github.com/maxb1906/aplomb/internal/model"
	"github.com/maxb1906/aplomb/internal/win"
)

const enrollments = `HKLM\SOFTWARE\Microsoft\Enrollments`

// Collect lit les réglages Office (compte courant), les inscriptions MDM,
// les stratégies de stockage amovible et des navigateurs.
func Collect(h model.Host) *model.Posture {
	out := &model.Posture{Values: map[string]model.RegValue{}}
	for id, s := range Settings {
		out.Values[id] = win.ReadPolicy(s.Policy, s.Local, s.Name)
	}
	for _, a := range Apps {
		for _, root := range []string{`HKLM\SOFTWARE\Microsoft\Office\16.0\`, `HKLM\SOFTWARE\WOW6432Node\Microsoft\Office\16.0\`} {
			if win.ReadValue(root+a+`\InstallRoot`, "Path").Exists {
				out.Office = append(out.Office, a)
				break
			}
		}
	}
	if len(out.Office) > 0 {
		if u, err := user.Current(); err == nil {
			out.OfficeUser = u.Username
		}
	}
	if ids, err := win.SubKeys(enrollments); err == nil {
		for _, id := range ids {
			k := enrollments + `\` + id
			p := win.ReadValue(k, "ProviderID").Str
			if p == "" {
				continue
			}
			out.Enrollments = append(out.Enrollments, model.Enrollment{ID: id, Provider: p,
				UPN: win.ReadValue(k, "UPN").Str, State: int(win.ReadValue(k, "EnrollmentState").Uint(0))})
		}
	}
	const appPaths = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\`
	for name, exe := range map[string]string{"edge": "msedge.exe", "chrome": "chrome.exe"} {
		if win.ReadValue(appPaths+exe, "").Exists {
			out.Browsers = append(out.Browsers, name)
		}
	}
	out.EdgeBlocklist = values(edgePol + `\ExtensionInstallBlocklist`)
	out.ChromeBlocklist = values(chromePol + `\ExtensionInstallBlocklist`)
	return out
}

func values(key string) []string {
	k, err := win.OpenKey(key)
	if err != nil {
		return nil
	}
	defer func() { _ = k.Close() }()
	names, _ := k.ReadValueNames(-1)
	var out []string
	for _, n := range names {
		if s, _, err := k.GetStringValue(n); err == nil {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}
