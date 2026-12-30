# pinkred ARTEX Defense Lab — Playbooks et triage SOC
**Redha Ferdi | pinkred**

Les alertes sont des hypothèses à examiner. Aucun blocage, isolement, changement de compte, collecte de secrets ni action destructive n'est automatisé.

| Signal | Référence existante | Vérification demandée à l'analyste |
|---|---|---|
| Anomalies Web | [PB-014](https://github.com/redha-ferdi/Cybersecurity/blob/main/09-Incident-Response/Playbooks/PB-014-Critical-Vulnerability.md) | Vérifier le périmètre, la configuration, les journaux WAF et les écarts confirmés |
| Identité et droits | [PB-002](https://github.com/redha-ferdi/Cybersecurity/blob/main/09-Incident-Response/Playbooks/PB-002-Suspicious-Login.md), [PB-004](https://github.com/redha-ferdi/Cybersecurity/blob/main/09-Incident-Response/Playbooks/PB-004-Privilege-Escalation.md) | Vérifier identité, ticket de changement, privilèges et activité légitime |
| Données | [PB-011](https://github.com/redha-ferdi/Cybersecurity/blob/main/09-Incident-Response/Playbooks/PB-011-Data-Breach.md) | Qualifier sensibilité, autorisation et impact ; escalade responsable |
| Endpoint | [PB-008](https://github.com/redha-ferdi/Cybersecurity/blob/main/09-Incident-Response/Playbooks/PB-008-Malware-EDR.md) | Examiner alerte, hôte et contexte métier |
| Corrélation multi-source | PB-002 et PB-008 | Recouper IDs de preuve et éviter toute attribution hâtive |

Triage → qualification → décision humaine → confinement approuvé si nécessaire → correction et reprise → RETEX. Les procédures PB restent la source de référence dans Cybersecurity.
