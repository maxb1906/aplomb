package posture

import (
	"sort"
	"strconv"
	"strings"

	"github.com/maxb1906/aplomb/internal/model"
	"github.com/maxb1906/aplomb/internal/rules"
)

func init() {
	rules.Register("OFF-001", internetMacros)
	rules.Register("OFF-002", vbaWarnings)
	rules.Register("MDM-001", managed)
	rules.Register("USB-001", usb)
	rules.Register("BRW-001", safeBrowsing)
	rules.Register("BRW-002", passwordManager)
	rules.Register("BRW-003", extensions)
}

func posture(c *rules.Ctx) (*model.Posture, *rules.Outcome) {
	p := c.Snap.Posture
	if p == nil {
		o := rules.Missing(c.Snap.Gaps.Get("posture"))
		return nil, &o
	}
	return p, nil
}

func show(v model.RegValue) string {
	switch {
	case !v.Exists:
		return "absent"
	case v.Num != nil:
		return strconv.FormatUint(*v.Num, 10)
	}
	return v.Str
}

var appNames = map[string]string{"word": "Word", "excel": "Excel", "powerpoint": "PowerPoint"}

func office(c *rules.Ctx) (*model.Posture, *rules.Outcome) {
	p, o := posture(c)
	if o != nil {
		return nil, o
	}
	if len(p.Office) == 0 {
		o := rules.NA("no_office")
		return nil, &o
	}
	return p, nil
}

// enableAll : VBAWarnings = 1 (« activer toutes les macros »).
func enableAll(v model.RegValue) bool { return v.Exists && v.Uint(0) == 1 }

// internetMacros : OFF-001. Depuis 2022, Office bloque par défaut les macros
// des fichiers venus d'Internet ; seule une stratégie contraire (0) ou
// « activer toutes les macros » lève ce blocage.
func internetMacros(c *rules.Ctx) rules.Outcome {
	p, o := office(c)
	if o != nil {
		return *o
	}
	var fs []rules.Finding
	ev := map[string]string{"user": p.OfficeUser}
	for _, a := range p.Office {
		v, w := p.Value("office_"+a+"_internet"), p.Value("office_"+a+"_vbawarnings")
		ev[a] = show(v)
		if (v.Exists && v.Uint(1) == 0) || enableAll(w) {
			fs = append(fs, rules.Finding{Object: appNames[a], GPO: v.Policy || w.Policy,
				Evidence: map[string]string{"blockcontentexecutionfrominternet": show(v), "vbawarnings": show(w), "user": p.OfficeUser},
				Params:   map[string]string{"app": appNames[a], "key": a}})
		}
	}
	if len(fs) > 0 {
		return rules.Failed(fs...)
	}
	return rules.Passed(ev)
}

// vbaWarnings : OFF-002, macros exécutées sans avertissement.
func vbaWarnings(c *rules.Ctx) rules.Outcome {
	p, o := office(c)
	if o != nil {
		return *o
	}
	var fs []rules.Finding
	ev := map[string]string{"user": p.OfficeUser}
	for _, a := range p.Office {
		w := p.Value("office_" + a + "_vbawarnings")
		ev[a] = show(w)
		if enableAll(w) {
			fs = append(fs, rules.Finding{Object: appNames[a], GPO: w.Policy,
				Evidence: map[string]string{"vbawarnings": show(w), "user": p.OfficeUser},
				Params:   map[string]string{"app": appNames[a], "key": a}})
		}
	}
	if len(fs) > 0 {
		return rules.Failed(fs...)
	}
	return rules.Passed(ev)
}

// managed : MDM-001, poste ni joint à un domaine (GPO) ni inscrit à un MDM.
func managed(c *rules.Ctx) rules.Outcome {
	p, o := posture(c)
	if o != nil {
		return *o
	}
	h := c.Snap.Host
	var providers []string
	for _, e := range p.Enrollments {
		providers = append(providers, e.Provider)
	}
	sort.Strings(providers)
	ev := map[string]string{"join_type": h.JoinType, "entra_joined": strconv.FormatBool(h.EntraJoined), "mdm": strings.Join(providers, ", ")}
	if h.JoinType == "domain" || len(providers) > 0 {
		return rules.Passed(ev)
	}
	return rules.Failed(rules.Finding{Evidence: ev})
}

// usb : USB-001, stockage amovible ni interdit ni en lecture seule.
func usb(c *rules.Ctx) rules.Outcome {
	p, o := posture(c)
	if o != nil {
		return *o
	}
	ev := map[string]string{}
	restricted := false
	for _, id := range []string{"usb_deny_all", "usb_disk_deny_read", "usb_disk_deny_write"} {
		v := p.Value(id)
		ev[id] = show(v)
		if v.Uint(0) == 1 {
			restricted = true
		}
	}
	st := p.Value("usbstor_start")
	ev["usbstor_start"] = show(st)
	if st.Uint(3) == 4 {
		restricted = true
	}
	if restricted {
		return rules.Passed(ev)
	}
	return rules.Failed(rules.Finding{Evidence: ev})
}

var browserNames = map[string]string{"edge": "Microsoft Edge", "chrome": "Google Chrome"}

func browsers(c *rules.Ctx) (*model.Posture, *rules.Outcome) {
	p, o := posture(c)
	if o != nil {
		return nil, o
	}
	if len(p.Browsers) == 0 {
		o := rules.NA("no_browser")
		return nil, &o
	}
	sort.Strings(p.Browsers)
	return p, nil
}

// safeBrowsing : BRW-001. Désactivé par stratégie : avertissement ; non
// imposé : information (l'utilisateur peut le couper).
func safeBrowsing(c *rules.Ctx) rules.Outcome {
	p, o := browsers(c)
	if o != nil {
		return *o
	}
	var fs []rules.Finding
	ev := map[string]string{}
	for _, b := range p.Browsers {
		var state string
		switch b {
		case "edge":
			v := p.Value("edge_smartscreen")
			ev["edge_smartscreen"] = show(v)
			state = map[bool]string{true: "enforced", false: "disabled"}[v.Uint(1) == 1]
			if !v.Exists {
				state = "default"
			}
		case "chrome":
			l, e := p.Value("chrome_sb_level"), p.Value("chrome_sb_enabled")
			ev["chrome_sb_level"], ev["chrome_sb_enabled"] = show(l), show(e)
			switch {
			case (l.Exists && l.Uint(1) == 0) || (e.Exists && e.Uint(1) == 0):
				state = "disabled"
			case l.Exists || e.Exists:
				state = "enforced"
			default:
				state = "default"
			}
		}
		if state == "enforced" {
			continue
		}
		f := rules.Finding{Object: browserNames[b], Evidence: map[string]string{"state": state}, Params: map[string]string{"browser": b}}
		if state == "disabled" {
			f.Level, f.GPO = rules.Warning, true
		}
		fs = append(fs, f)
	}
	if len(fs) > 0 {
		return rules.Failed(fs...)
	}
	return rules.Passed(ev)
}

// passwordManager : BRW-002, gestionnaire de mots de passe du navigateur
// non désactivé par stratégie.
func passwordManager(c *rules.Ctx) rules.Outcome {
	p, o := browsers(c)
	if o != nil {
		return *o
	}
	var fs []rules.Finding
	ev := map[string]string{}
	for _, b := range p.Browsers {
		v := p.Value(b + "_password")
		ev[b+"_password"] = show(v)
		if !v.Exists || v.Uint(1) != 0 {
			fs = append(fs, rules.Finding{Object: browserNames[b], Evidence: map[string]string{"PasswordManagerEnabled": show(v)}, Params: map[string]string{"browser": b}})
		}
	}
	if len(fs) > 0 {
		return rules.Failed(fs...)
	}
	return rules.Passed(ev)
}

// extensions : BRW-003, extensions installables sans liste blanche
// (ExtensionInstallBlocklist ne contient pas « * »).
func extensions(c *rules.Ctx) rules.Outcome {
	p, o := browsers(c)
	if o != nil {
		return *o
	}
	var fs []rules.Finding
	ev := map[string]string{}
	for _, b := range p.Browsers {
		list := p.EdgeBlocklist
		if b == "chrome" {
			list = p.ChromeBlocklist
		}
		star := false
		for _, x := range list {
			if x == "*" {
				star = true
			}
		}
		ev[b+"_blocklist"] = strings.Join(list, ", ")
		if !star {
			fs = append(fs, rules.Finding{Object: browserNames[b], Evidence: map[string]string{"blocklist": strings.Join(list, ", ")}, Params: map[string]string{"browser": b}})
		}
	}
	if len(fs) > 0 {
		return rules.Failed(fs...)
	}
	return rules.Passed(ev)
}
