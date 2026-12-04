# Recette — Aplomb (ajouts des pistes, lot geometre)

Validé sur la devbox : évaluateurs sur relevés fictifs (`testdata/snapshots`), textes FR/NL/EN, remédiations, compilation windows/amd64 et windows/arm64. Le reste de la recette d'Aplomb est décrit dans `lab/README.md` et `docs/STRUCTURE.md` (étape 12 bis).

**À valider sur VM Windows (règles DEF-008, OFF-*, MDM-001, USB-001, BRW-*) :**
- [ ] DEF-008 : règles ASR imposées par GPO (`…\Windows Defender Exploit Guard\ASR\Rules`, valeurs chaîne « 1 ») et par `Add-MpPreference` ; Defender passif (autre antivirus) → non applicable.
- [ ] OFF-001/OFF-002 : `lab/make-vulnerable.ps1` (Word, compte courant) ; Office absent → non applicable ; Office 32 bits (WOW6432Node) détecté ; audit lancé par un autre compte administrateur que l'utilisateur (réglages HKCU de l'administrateur : limite documentée).
- [ ] MDM-001 : poste Intune (Entra joint + inscription « MS DM Server ») → conforme ; poste en groupe de travail → info.
- [ ] USB-001 : stratégie « Disques amovibles : refuser l'accès en écriture » → conforme.
- [ ] BRW-001..003 : Edge et Chrome installés (App Paths), stratégies HKLM Edge/Chrome ; Chrome absent → seul Edge évalué.
