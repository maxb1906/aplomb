// Package posture contrôle les réglages applicatifs et la gestion du poste :
// macros Office (OFF), gestion MDM (MDM), stockage amovible (USB),
// navigateurs (BRW). Lecture du registre uniquement.
package posture

// setting : clé de stratégie (prioritaire) puis clé locale.
type setting struct {
	Policy, Local, Name string
}

// Apps : applications Office contrôlées (nom du registre).
var Apps = []string{"word", "excel", "powerpoint"}

const (
	officePol   = `HKCU\SOFTWARE\Policies\Microsoft\Office\16.0\`
	officeLocal = `HKCU\SOFTWARE\Microsoft\Office\16.0\`
	removable   = `HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices`
	removDisks  = removable + `\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}`
	edgePol     = `HKLM\SOFTWARE\Policies\Microsoft\Edge`
	chromePol   = `HKLM\SOFTWARE\Policies\Google\Chrome`
)

// Settings liste les valeurs collectées, par identifiant.
var Settings = func() map[string]setting {
	m := map[string]setting{
		"usb_deny_all":        {Policy: removable, Name: "Deny_All"},
		"usb_disk_deny_read":  {Policy: removDisks, Name: "Deny_Read"},
		"usb_disk_deny_write": {Policy: removDisks, Name: "Deny_Write"},
		"usbstor_start":       {Local: `HKLM\SYSTEM\CurrentControlSet\Services\USBSTOR`, Name: "Start"},
		"edge_smartscreen":    {Policy: edgePol, Name: "SmartScreenEnabled"},
		"edge_password":       {Policy: edgePol, Name: "PasswordManagerEnabled"},
		"chrome_sb_level":     {Policy: chromePol, Name: "SafeBrowsingProtectionLevel"},
		"chrome_sb_enabled":   {Policy: chromePol, Name: "SafeBrowsingEnabled"},
		"chrome_password":     {Policy: chromePol, Name: "PasswordManagerEnabled"},
	}
	for _, a := range Apps {
		m["office_"+a+"_internet"] = setting{Policy: officePol + a + `\Security`, Name: "blockcontentexecutionfrominternet"}
		m["office_"+a+"_vbawarnings"] = setting{Policy: officePol + a + `\Security`, Local: officeLocal + a + `\Security`, Name: "VBAWarnings"}
	}
	return m
}()
