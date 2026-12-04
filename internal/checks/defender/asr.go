package defender

import (
	"sort"
	"strconv"
	"strings"

	"github.com/maxb1906/aplomb/internal/model"
	"github.com/maxb1906/aplomb/internal/rules"
)

// KeyASR : règles ASR attendues en mode Bloquer (identifiant → nom Microsoft).
// Choix maison : les règles qui coupent les chaînes d'attaque les plus
// courantes en PME (pièce jointe, macro, vol d'identifiants, clé USB).
var KeyASR = map[string]string{
	"d4f940ab-401b-4efc-aadc-ad5f3c50688a": "Block all Office applications from creating child processes",
	"3b576869-a4ec-4529-8536-b80a7769e899": "Block Office applications from creating executable content",
	"75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84": "Block Office applications from injecting code into other processes",
	"9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2": "Block credential stealing from the Windows local security authority subsystem (lsass.exe)",
	"be9ba2d9-53ea-4cdc-84e5-9b1eeee46550": "Block executable content from email client and webmail",
	"5beb7efe-fd9a-4556-801d-275e5ffc04cc": "Block execution of potentially obfuscated scripts",
	"d3e037e1-3eb8-44c8-a917-57927947596d": "Block JavaScript or VBScript from launching downloaded executable content",
	"b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4": "Block untrusted and unsigned processes that run from USB",
	"56a863a9-875e-4185-98a7-b882c64b5ce5": "Block abuse of exploited vulnerable signed drivers",
}

// EffectiveASR fusionne préférences et stratégie (la stratégie l'emporte).
func EffectiveASR(d *model.Defender) map[string]int {
	out := map[string]int{}
	if d.Prefs != nil {
		for _, r := range d.Prefs.ASR {
			out[strings.ToLower(r.ID)] = r.Action
		}
	}
	for _, r := range d.PolicyASR {
		out[strings.ToLower(r.ID)] = r.Action
	}
	return out
}

func asrActive(a int) bool { return a == 1 || a == 2 || a == 6 }

var actionName = map[int]string{0: "off", 1: "block", 2: "audit", 6: "warn"}

// asrDetail : DEF-008, règles clés non bloquantes (audit, avertir, absentes).
func asrDetail(c *rules.Ctx) rules.Outcome {
	d, o := status(c)
	if o != nil {
		return *o
	}
	eff := EffectiveASR(d)
	active := 0
	for _, a := range eff {
		if asrActive(a) {
			active++
		}
	}
	if active == 0 {
		if d.Prefs == nil && len(d.PolicyASR) == 0 {
			return rules.Missing(d.Gaps.Get("status"))
		}
		return rules.NA("asr_none")
	}
	ids := make([]string, 0, len(KeyASR))
	for id := range KeyASR {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return KeyASR[ids[i]] < KeyASR[ids[j]] })
	policy := len(d.PolicyASR) > 0
	var fs []rules.Finding
	for _, id := range ids {
		a, ok := eff[id]
		if ok && a == 1 {
			continue
		}
		state := "absent"
		if ok {
			state = actionName[a]
			if state == "" {
				state = strconv.Itoa(a)
			}
		}
		fs = append(fs, rules.Finding{Object: KeyASR[id] + " (" + state + ")", GPO: policy,
			Evidence: map[string]string{"id": id, "state": state},
			Params:   map[string]string{"id": id, "state": state}})
	}
	if len(fs) > 0 {
		return rules.Failed(fs...)
	}
	return rules.Passed(map[string]string{"key_rules_blocking": strconv.Itoa(len(KeyASR))})
}
