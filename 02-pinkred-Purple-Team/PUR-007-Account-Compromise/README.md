# PUR-007 — Succès après échecs

<!-- pinkred:identity:start -->
**pinkred Blue & Purple Team Lab — Redha Ferdi**

*Sécurité opérationnelle · SOC, détection et réponse aux incidents — Exercices coordonnés de simulation et détection / PUR 007 Account Compromise*
<!-- pinkred:identity:end -->

- Source : Rejouer les événements JSON synthétiques construits par le moteur ; aucun incident ni système réel.
- Règles à valider : D001, D002, PR-002.
- Référence : MITRE T1078 (hypothèse). Mapping pédagogique, pas une attribution.
- Procédure : [PB-002](https://github.com/redha-ferdi/Cybersecurity/blob/main/09-Incident-Response/Playbooks/PB-002-Suspicious-Login.md). Qualifier avant décision ; aucune action automatique.

## Déroulement
1. Noter le périmètre et l'identifiant de l'exercice.
2. Exécuter le moteur Purple Team, relever preuve, règle et résultat.
3. Étudier l'alerte / le contrôle et un faux positif possible.
4. Corréler authentification et contexte ; vérifier MFA et session.
5. Documenter la décision humaine et les preuves minimisées.
6. Rejouer le contrôle négatif synthétique ; ce n’est pas une remédiation réelle. Vérifier que le signal attendu disparaît, sans conclure à l'absence de risque.

<!-- pinkred:signature:start -->
Projet personnel de démonstration technique, développé dans le cadre de ma veille technologique et de ma démarche d'amélioration continue. Les scénarios sont documentés et validés dans un environnement de laboratoire contrôlé.

La validation porte exclusivement sur les scénarios explicitement testés ; les limites, prérequis et éléments non testés restent indiqués dans la documentation.

**Redha Ferdi | pinkred**
<!-- pinkred:signature:end -->
