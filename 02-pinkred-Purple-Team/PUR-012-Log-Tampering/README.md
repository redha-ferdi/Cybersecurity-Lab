# PUR-012 — Alerte intégrité des journaux

<!-- pinkred:identity:start -->
**pinkred Blue & Purple Team Lab — Redha Ferdi**

*Sécurité opérationnelle · SOC, détection et réponse aux incidents — Exercices coordonnés de simulation et détection / PUR 012 Log Tampering*
<!-- pinkred:identity:end -->

- Source : Rejouer les événements JSON synthétiques construits par le moteur ; aucun incident ni système réel.
- Règles à valider : PR-006.
- Référence : MITRE T1070.001 (hypothèse). Mapping pédagogique, pas une attribution.
- Procédure : [PB-006](https://github.com/redha-ferdi/Cybersecurity/blob/main/09-Incident-Response/Playbooks/PB-006-Log-Tampering.md). Qualifier avant décision ; aucune action automatique.

## Déroulement
1. Noter le périmètre et l'identifiant de l'exercice.
2. Exécuter le moteur Purple Team, relever preuve, règle et résultat.
3. Étudier l'alerte / le contrôle et un faux positif possible.
4. Vérifier activité administrative, collecte et intégrité des preuves.
5. Documenter la décision humaine et les preuves minimisées.
6. Rejouer le contrôle négatif synthétique ; ce n’est pas une remédiation réelle. Vérifier que le signal attendu disparaît, sans conclure à l'absence de risque.

<!-- pinkred:signature:start -->
Projet personnel de démonstration technique, développé dans le cadre de ma veille technologique et de ma démarche d'amélioration continue. Les scénarios sont documentés et validés dans un environnement de laboratoire contrôlé.

La validation porte exclusivement sur les scénarios explicitement testés ; les limites, prérequis et éléments non testés restent indiqués dans la documentation.

**Redha Ferdi | pinkred**
<!-- pinkred:signature:end -->
