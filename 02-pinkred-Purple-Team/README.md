# Catalogue Purple Team

<!-- pinkred:identity:start -->
**pinkred Blue & Purple Team Lab — Redha Ferdi**

*Sécurité opérationnelle · SOC, détection et réponse aux incidents — Exercices coordonnés de simulation et détection*
<!-- pinkred:identity:end -->

| ID | Scénario | Test / règle | Playbook | Référence |
|---|---|---|---|---|
| PUR-001 | Accès API non autorisé | PT-01 / WEB-01 | [PB-014](https://github.com/redha-ferdi/Cybersecurity/blob/main/09-Incident-Response/Playbooks/PB-014-Critical-Vulnerability.md) | OWASP WSTG-ATHZ-04 |
| PUR-002 | Interface de diagnostic | PT-02 / WEB-02 | [PB-014](https://github.com/redha-ferdi/Cybersecurity/blob/main/09-Incident-Response/Playbooks/PB-014-Critical-Vulnerability.md) | OWASP WSTG (configuration) |
| PUR-003 | Marqueur HTML non encodé | PT-03 / WEB-03 | [PB-014](https://github.com/redha-ferdi/Cybersecurity/blob/main/09-Incident-Response/Playbooks/PB-014-Critical-Vulnerability.md) | OWASP WSTG (validation entrée/sortie) |
| PUR-004 | Erreur applicative détaillée | PT-04 / WEB-04 | [PB-014](https://github.com/redha-ferdi/Cybersecurity/blob/main/09-Incident-Response/Playbooks/PB-014-Critical-Vulnerability.md) | OWASP WSTG-ERRH-01 |
| PUR-005 | Durcissement HTTP | PT-05 / WEB-05 | [PB-014](https://github.com/redha-ferdi/Cybersecurity/blob/main/09-Incident-Response/Playbooks/PB-014-Critical-Vulnerability.md) | OWASP Secure Headers |
| PUR-006 | Échecs auth répétés | D001 / PR-001 | [PB-001](https://github.com/redha-ferdi/Cybersecurity/blob/main/09-Incident-Response/Playbooks/PB-001-Repeated-Login-Failures.md) | MITRE T1110 |
| PUR-007 | Succès après échecs | D001 / D002 / PR-002 | [PB-002](https://github.com/redha-ferdi/Cybersecurity/blob/main/09-Incident-Response/Playbooks/PB-002-Suspicious-Login.md) | MITRE T1078 (hypothèse) |
| PUR-008 | Changement de privilège | D003 / PR-004 | [PB-004](https://github.com/redha-ferdi/Cybersecurity/blob/main/09-Incident-Response/Playbooks/PB-004-Privilege-Escalation.md) | MITRE T1098 (hypothèse) |
| PUR-009 | Alerte PowerShell | PR-005 | [PB-005](https://github.com/redha-ferdi/Cybersecurity/blob/main/09-Incident-Response/Playbooks/PB-005-PowerShell-Alert.md) | MITRE T1059.001 (hypothèse) |
| PUR-010 | Signal EDR malware (scénario ransomware) | PR-008 | [PB-010](https://github.com/redha-ferdi/Cybersecurity/blob/main/09-Incident-Response/Playbooks/PB-010-Ransomware.md) | MITRE non attribué |
| PUR-011 | Transfert sortant inhabituel | D004 | [PB-011](https://github.com/redha-ferdi/Cybersecurity/blob/main/09-Incident-Response/Playbooks/PB-011-Data-Breach.md) | MITRE non attribué |
| PUR-012 | Alerte intégrité des journaux | PR-006 | [PB-006](https://github.com/redha-ferdi/Cybersecurity/blob/main/09-Incident-Response/Playbooks/PB-006-Log-Tampering.md) | MITRE T1070.001 (hypothèse) |

[Catalogue machine](catalog.json). WEB-01..05 : contrôles locaux sur preuves de test, pas détection native SIEM. Dxxx : moteur SOC local. PR-xxx : moteur de référence Cybersecurity. Les contrôles négatifs synthétiques ne sont pas des preuves de correction en production.

<!-- pinkred:signature:start -->
Projet personnel de démonstration technique, développé dans le cadre de ma veille technologique et de ma démarche d'amélioration continue. Les scénarios sont documentés et validés dans un environnement de laboratoire contrôlé.

La validation porte exclusivement sur les scénarios explicitement testés ; les limites, prérequis et éléments non testés restent indiqués dans la documentation.

**Redha Ferdi | pinkred**
<!-- pinkred:signature:end -->
