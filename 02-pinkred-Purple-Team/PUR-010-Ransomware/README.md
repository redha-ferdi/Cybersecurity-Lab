# PUR-010 — Signal EDR malware (scénario ransomware)

<!-- pinkred:identity:start -->
**pinkred Blue & Purple Team Lab — Redha Ferdi**

*Sécurité opérationnelle · SOC, détection et réponse aux incidents — Exercices coordonnés de simulation et détection / PUR 010 Ransomware*
<!-- pinkred:identity:end -->

- Source : Rejouer les événements JSON synthétiques construits par le moteur ; aucun incident ni système réel.
- Règles à valider : PR-008.
- Référence : MITRE non attribué. Mapping pédagogique, pas une attribution.
- Procédure : [PB-010](https://github.com/redha-ferdi/Cybersecurity/blob/main/09-Incident-Response/Playbooks/PB-010-Ransomware.md). Qualifier avant décision ; aucune action automatique.

## Déroulement
1. Noter le périmètre et l'identifiant de l'exercice.
2. Exécuter le moteur Purple Team, relever preuve, règle et résultat.
3. Étudier l'alerte / le contrôle et un faux positif possible.
4. Qualifier signal et impact ; PB-008 pour triage EDR, PB-010 si suspicion ransomware confirmée.
5. Documenter la décision humaine et les preuves minimisées.
6. Rejouer le contrôle négatif synthétique ; ce n’est pas une remédiation réelle. Vérifier que le signal attendu disparaît, sans conclure à l'absence de risque.

<!-- pinkred:signature:start -->
Projet personnel de démonstration technique, développé dans le cadre de ma veille technologique et de ma démarche d'amélioration continue. Les scénarios sont documentés et validés dans un environnement de laboratoire contrôlé.

La validation porte exclusivement sur les scénarios explicitement testés ; les limites, prérequis et éléments non testés restent indiqués dans la documentation.

**Redha Ferdi | pinkred**
<!-- pinkred:signature:end -->
