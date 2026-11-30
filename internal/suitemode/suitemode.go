// Package suitemode implémente « aplomb suite » : le contrat de la suite
// Géomètre (github.com/maxb1906/socle/suite). Aucune fenêtre, aucune
// question : l'audit en lecture seule, les rapports natifs (HTML, Markdown,
// JSON — jamais le script de remédiation) dans --out et result.json.
package suitemode

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/maxb1906/socle/suite"

	"github.com/maxb1906/aplomb/internal/app"
	"github.com/maxb1906/aplomb/internal/collect"
	"github.com/maxb1906/aplomb/internal/i18n"
	"github.com/maxb1906/aplomb/internal/model"
	"github.com/maxb1906/aplomb/internal/report"
	"github.com/maxb1906/aplomb/internal/rules"
)

// Tool est Aplomb vu par la console.
type Tool struct {
	Version string
	Bundle  *i18n.Bundle
}

// Manifest implémente suite.Tool.
func (t Tool) Manifest() suite.Manifest {
	return suite.Manifest{
		Tool: "aplomb", Version: t.Version, Domain: "securite-windows", Scope: suite.ScopeMachine,
		Profiles: []suite.Profile{{
			ID:        "rapide",
			Label:     suite.T("Audit de sécurité complet", "Full security audit"),
			Admin:     suite.AdminRecommended,
			Remote:    true,
			DurationS: 60,
			// profile : poste | serveur | dc (vide : détection) ; snapshot :
			// évaluer une collecte enregistrée (tests, analyse hors ligne).
			Params:    map[string]any{"profile": "", "snapshot": ""},
			Footprint: suite.T("Lecture seule (registre, WMI, API Windows) ; aucun trafic réseau.", "Read-only (registry, WMI, Windows APIs); no network traffic."),
		}},
		Outputs: []string{"html", "md", "json"},
	}
}

// Run implémente suite.Tool.
func (t Tool) Run(ctx context.Context, req *suite.Request, em *suite.Emitter) (*suite.Result, error) {
	fr, en := t.Bundle.Translator("fr"), t.Bundle.Translator("en")
	cfg, err := app.LoadConfig(req.Data)
	if err != nil {
		em.Warn("config.yaml: " + err.Error())
	}
	var snap *model.Snapshot
	if p := req.Param("snapshot", ""); p != "" {
		em.Phase("load", suite.T("Lecture de la collecte enregistrée", "Loading the recorded collection"))
		if snap, err = model.Load(p); err != nil {
			return nil, err
		}
	} else {
		em.Phase("collect", suite.T("Collecte", "Collection"))
		n := 0
		snap, err = collect.Collect(t.Version, func(section string) {
			n++
			em.Phase("collect."+section, suite.T(fr.T("section."+section), en.T("section."+section)))
			em.Progress(n * 9) // 9 sections
		})
		if errors.Is(err, collect.ErrNotWindows) {
			return &suite.Result{Status: suite.StatusError,
				Summary: suite.T("L'audit de sécurité n'est possible que sous Windows.", "The security audit only runs on Windows."),
				Gaps:    []suite.Gap{{Reason: suite.GapNotWindows, Impact: suite.T("Aucun contrôle effectué.", "No check performed.")}}}, nil
		}
		if err != nil {
			return nil, err
		}
	}
	if err := ctx.Err(); err != nil {
		return &suite.Result{Summary: suite.T("Audit interrompu pendant la collecte.", "Audit interrupted during collection.")}, nil
	}
	em.Phase("evaluate", suite.T("Évaluation et rapports", "Evaluation and reports"))
	out, err := app.Produce(snap, cfg, t.Bundle, app.Request{
		Version: t.Version, Profile: req.Param("profile", ""), ReportLang: req.ReportLang, UILang: req.Lang,
		Formats: []string{"html", "md", "json"}, OutBase: req.Out, DataDir: req.Data,
	})
	var ie *app.InputError
	if errors.As(err, &ie) {
		return nil, fmt.Errorf("%s", ie.Message(en))
	}
	if err != nil {
		return nil, err
	}
	em.Progress(95)
	return t.result(out, req.Out, em)
}

// severity traduit le niveau d'une règle Aplomb.
func severity(level string) suite.Severity {
	switch level {
	case rules.Critical:
		return suite.SevCritical
	case rules.Warning:
		return suite.SevMedium
	}
	return suite.SevLow
}

func (t Tool) result(out *app.Output, outDir string, em *suite.Emitter) (*suite.Result, error) {
	cat, err := rules.Default()
	if err != nil {
		return nil, err
	}
	vfr := report.BuildView(out.Report, report.Options{Translator: t.Bundle.Translator("fr"), Catalog: cat})
	ven := report.BuildView(out.Report, report.Options{Translator: t.Bundle.Translator("en"), Catalog: cat})
	enByID := map[string]report.Item{}
	for _, it := range ven.Issues {
		enByID[it.ID] = it
	}
	ref := ""
	if p := out.HTMLPath(); p != "" {
		if rel, err := filepath.Rel(outDir, p); err == nil {
			ref = filepath.ToSlash(rel)
		}
	}
	res := &suite.Result{}
	for _, it := range vfr.Issues {
		e := enByID[it.ID]
		f := suite.Finding{
			ID: "APL-" + it.ID, Severity: severity(it.Level), TitleKey: "rule." + it.ID,
			Title: suite.T(it.Title, e.Title), Hint: suite.T(it.Summary, e.Summary), Ref: ref,
		}
		if len(it.Findings) > 0 {
			f.Params = map[string]string{"objects": fmt.Sprint(len(it.Findings))}
			if it.Findings[0].Object != "" {
				f.Params["object"] = it.Findings[0].Object
			}
		}
		res.Counts.Add(f.Severity)
		res.Findings = append(res.Findings, f)
		em.Finding(f)
	}
	sort.SliceStable(res.Findings, func(i, j int) bool { return res.Findings[i].Severity.Rank() < res.Findings[j].Severity.Rank() })
	s := out.Report.Score
	if s.Score >= 0 {
		sc := s.Score
		res.Score = &sc
	}
	res.Summary = suite.T(strings.Join(vfr.Summary, " "), strings.Join(ven.Summary, " "))
	if n := s.Counts.NotChecked; n > 0 {
		reason, fr, en := suite.GapUnavailable, "%d contrôle(s) n'ont pas pu être vérifiés.", "%d check(s) could not be verified."
		if !out.Report.Meta.Elevated {
			reason, fr, en = suite.GapNotAdmin, "%d contrôle(s) non vérifiés sans droits administrateur.", "%d check(s) not verified without administrator rights."
		}
		res.Gaps = append(res.Gaps, suite.Gap{Reason: reason, Impact: suite.T(fmt.Sprintf(fr, n), fmt.Sprintf(en, n))})
	}
	return res, nil
}
