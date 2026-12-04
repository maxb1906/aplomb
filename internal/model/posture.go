package model

// Posture regroupe les réglages des applications et de la gestion du poste
// lus dans le registre : macros Office, gestion MDM, stockage amovible,
// navigateurs (règles OFF, MDM, USB, BRW).
type Posture struct {
	// Values : valeurs de registre par identifiant (voir checks/posture).
	Values map[string]RegValue `json:"values"`
	// Office : applications Office installées (word, excel, powerpoint) ;
	// vide si Office est absent.
	Office []string `json:"office,omitempty"`
	// OfficeUser : compte dont les réglages Office (HKCU) ont été lus.
	OfficeUser string `json:"office_user,omitempty"`
	// Enrollments : inscriptions MDM (Intune ou autre fournisseur).
	Enrollments []Enrollment `json:"enrollments,omitempty"`
	// Browsers : navigateurs installés (edge, chrome).
	Browsers []string `json:"browsers,omitempty"`
	// EdgeBlocklist, ChromeBlocklist : liste ExtensionInstallBlocklist imposée.
	EdgeBlocklist   []string `json:"edge_blocklist,omitempty"`
	ChromeBlocklist []string `json:"chrome_blocklist,omitempty"`
	Gaps            Gaps     `json:"gaps,omitempty"`
}

// Enrollment est une inscription à un service de gestion des appareils.
type Enrollment struct {
	ID       string `json:"id"`
	Provider string `json:"provider"`
	UPN      string `json:"upn,omitempty"`
	State    int    `json:"state"`
}

// Value renvoie la valeur id (vide si absente).
func (p *Posture) Value(id string) RegValue {
	if p == nil || p.Values == nil {
		return RegValue{}
	}
	return p.Values[id]
}
