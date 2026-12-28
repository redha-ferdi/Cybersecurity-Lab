# PUR-003 — Marqueur HTML non encodé

<!-- pinkred:identity:start -->
**pinkred Blue & Purple Team Lab — Redha Ferdi**

*Sécurité opérationnelle · SOC, détection et réponse aux incidents — Exercices coordonnés de simulation et détection / PUR 003 HTML Injection*
<!-- pinkred:identity:end -->

- Source : Exécuter le test PT-03 sur les fixtures HTTP loopback via l'export Pentest-Lab.
- Règles à valider : WEB-03.
- Référence : OWASP WSTG (validation entrée/sortie). Mapping pédagogique, pas une attribution.
- Procédure : [PB-014](https://github.com/redha-ferdi/Cybersecurity/blob/main/09-Incident-Response/Playbooks/PB-014-Critical-Vulnerability.md). Utiliser comme modèle de traitement de vulnérabilité, selon criticité, pas comme preuve d’incident.

## Déroulement
1. Noter le périmètre et l'identifiant de l'exercice.
2. Exécuter le moteur Purple Team, relever preuve, règle et résultat.
3. Étudier l'alerte / le contrôle et un faux positif possible.
4. Vérifier encodage de sortie ; marqueur inerte, aucune exécution JavaScript.
5. Documenter la décision humaine et les preuves minimisées.
6. Comparer les preuves de la variante corrigée. Vérifier que le signal attendu disparaît, sans conclure à l'absence de risque.

<!-- pinkred:signature:start -->
Projet personnel de démonstration technique, développé dans le cadre de ma veille technologique et de ma démarche d'amélioration continue. Les scénarios sont documentés et validés dans un environnement de laboratoire contrôlé.

La validation porte exclusivement sur les scénarios explicitement testés ; les limites, prérequis et éléments non testés restent indiqués dans la documentation.

**Redha Ferdi | pinkred**
<!-- pinkred:signature:end -->
