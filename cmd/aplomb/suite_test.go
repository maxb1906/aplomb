package main

import (
	"path/filepath"
	"testing"

	"github.com/maxb1906/socle/v2/suite/conformance"
)

// TestSuiteConformance vérifie « aplomb suite » avec le kit de la suite, sur
// une collecte enregistrée (la collecte réelle est vérifiée par la CI Windows).
func TestSuiteConformance(t *testing.T) {
	if testing.Short() {
		t.Skip("compile l'exe")
	}
	snap, _ := filepath.Abs(filepath.Join("..", "..", "testdata", "snapshots", "vulnerable-workstation.json"))
	exe := conformance.Build(t, ".", "")
	r := conformance.Test(t, conformance.Options{Command: []string{exe}, Tool: "aplomb", Params: map[string]any{"snapshot": snap}})
	if len(r.Results) != 1 {
		t.Fatal("aucun résultat")
	}
	res := r.Results[0]
	if res.Status != "fail" || res.Counts.Critical == 0 || res.Score == nil || len(res.Artifacts) != 3 {
		t.Errorf("résultat inattendu : statut %s, compteurs %+v, %d artefacts", res.Status, res.Counts, len(res.Artifacts))
	}
	for _, f := range res.Findings {
		if f.Title.FR == f.Title.EN || f.Ref == "" {
			t.Errorf("%s : titres %q / %q, ref %q", f.ID, f.Title.FR, f.Title.EN, f.Ref)
		}
	}
}
