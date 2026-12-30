# pinkred Cybersecurity-Lab V2 — Blue & Purple Team

<!-- pinkred:identity:start -->
**pinkred Blue & Purple Team Lab — Redha Ferdi**

*Sécurité opérationnelle · SOC, détection et réponse aux incidents*
<!-- pinkred:identity:end -->

SOC • SIEM • Detection engineering • Threat triage • Incident response

Laboratoire autonome de cybersécurité défensive, conçu pour illustrer l'analyse de journaux, la corrélation d'événements, la qualification d'alertes et le suivi de remédiation. Il complète le référentiel Cybersecurity (GRC, architecture SIEM, règles PR et playbooks PB).

Ce dépôt est une **simulation pédagogique**. Les identités, hôtes, adresses, chronologies et résultats sont fictifs. Il ne contient aucun journal client, secret, données de santé ou outil d'attaque. Les alertes ne constituent pas une preuve de compromission.

![pinkred](assets/pinkred.webp)

## Parcours Purple Team

- [Cybersecurity](https://github.com/redha-ferdi/Cybersecurity) : référentiel GRC / architecture / PR / PB.
- [Pentest-Lab](https://github.com/redha-ferdi/Pentest-Lab) : preuves de cinq tests Web/API loopback avant/après.
- **Ce dépôt** : SOC opérationnel D001–D004, investigations SQL, orchestration de 12 exercices PUR, contrôles et restitution.

```mermaid
flowchart LR
 PT[Pentest-Lab : preuves locales] --> PUR[Cybersecurity-Lab : Purple Team]
 SYN[Fixtures synthétiques] --> PUR
 REF[Cybersecurity : PR et PB] --> PUR
 PUR --> SOC[Détection et preuves]
 SOC --> REPORT[Rapport et dashboard]
 REPORT --> REVIEW[Revue humaine et re-test]
```

| Dossier | Rôle |
|---|---|
| [01-Blue-Team](01-Blue-Team/) | Accès au SOC historique et investigations |
| [02-pinkred-Purple-Team](02-pinkred-Purple-Team/) | 12 scénarios et catalogue |
| [03-SIEM-Detection-Validation](03-SIEM-Detection-Validation/) | Périmètre de validation et mappings |
| [04-Incident-Response-Exercises](04-Incident-Response-Exercises/) | Procédures et validation humaine |
| [05-Forensic-Investigations](05-Forensic-Investigations/) | Analyse des preuves synthétiques |
| [06-SOC-Automation](06-SOC-Automation/) | Runbook et automatisation sans action système |
| [07-pinkred-Purple-Team-Engine](07-pinkred-Purple-Team-Engine/) | Exécution locale |
| [08-pinkred-SOC-Dashboard](08-pinkred-SOC-Dashboard/) | Tableau de bord filtrable |
| [09-Reports](09-Reports/) | Rapport de référence |
| [10-MITRE-ATTACK-Coverage](10-MITRE-ATTACK-Coverage/) | Hypothèses ATT&CK / limites |
| [11-pinkred-ARTEX-Defense-Lab](11-pinkred-ARTEX-Defense-Lab/) | Veille ARTEX, détection comportementale, corrélation SIEM, playbooks et analyse IA locale |

### Exécution intégrée
Cloner les trois dépôts côte à côte (comme dans GitHub Desktop). Depuis Cybersecurity-Lab :
```bash
python src/purple_team.py --output purple-output
python -m unittest discover -s tests -v
node tests/test_purple_dashboard.cjs
```
Le dossier de sortie doit être nouveau. Le moteur exécute les deux modules locaux des dépôts frères et les règles SOC existantes, sans connexion Internet, sauf HTTP loopback des fixtures Pentest. Ouvrir `purple-output/dashboard.html`. Sous Windows, `launch-purple.bat` utilise le même moteur et refuse d'écraser un rapport existant.

Les WEB-01 à 05 sont des contrôles de preuves de test ; les signaux PR préclassés et les contrôles négatifs synthétiques ne simulent pas une vraie attaque. Aucun résultat de couverture commerciale native n'est revendiqué. [Arborescence](TREE.md).

Les tests GitHub Actions de ce dépôt vérifient les modules locaux. La validation intégrée exige les trois dépôts ; elle est exécutée localement avec le moteur décrit ci-dessus.

## Workflow SOC historique

```mermaid
flowchart LR
  A[Événements fictifs JSONL] --> B[Validation et normalisation UTC]
  B --> C[Détection par règles]
  C --> D[Corrélation temporelle]
  D --> E[Rapport JSON et SQLite]
  E --> F[Triage et investigation]
  F --> G[Remédiation et retour d'expérience]
```

## Démarrage

Python 3.10+ ; aucune dépendance externe ni connexion réseau.

```bash
python src/soc_lab.py data/events.jsonl --output report.json --database investigation.db
python -m unittest discover -s tests -v
```

Le rapport JSON est créé dans le chemin demandé. La base SQLite contient les événements normalisés et les alertes pour permettre des investigations SQL. Les chemins de sortie ne doivent pas déjà exister. Une copie de référence du rapport est dans [examples/report.json](examples/report.json).

## Règles de détection

| ID | Signal | Seuil de simulation |
|---|---|---|
| D001 | Échecs d'authentification rapprochés | 5 en 5 minutes, même identité/source/hôte |
| D002 | Succès après série d'échecs | Succès dans les 10 minutes suivant D001 |
| D003 | Ajout à un groupe privilégié | Changement d'habilitation signalé dans le journal |
| D004 | Volume sortant inhabituel | ≥ 100 MiB sur 10 min, même identité/source/hôte/destination externe |

Les seuils sont des exemples, pas des seuils universels pour un SOC. Les alertes sont dédupliquées par règle, clé et fenêtre d'alerte ; leur fréquence n'est pas assimilable à un nombre d'incidents. Aucun blocage ni action automatique n'est exécuté.

## Dossiers

| Ressource | Utilité |
|---|---|
| [Jeu d'événements](data/events.jsonl) | Authentification, privilèges, transfert et activité normale |
| [Catalogue des règles](rules/catalog.md) | Logique, sources, faux positifs, remédiation |
| [Requêtes SQL](investigations/queries.sql) | Chronologie et recherche de contexte |
| [Cas SOC](investigations/case-study.md) | Investigation d'une séquence, hypothèses et mesures |
| [Exercices](exercises/lab.md) | Exercices indépendants avec corrigé |
| [Tests](tests/test_soc_lab.py) | Contrôles de parsing, détection, seuils et export |

## Positionnement

Mon parcours en infrastructure, sécurité opérationnelle, gestion des incidents et systèmes critiques constitue le contexte de ce portfolio. Ce laboratoire est un projet de démonstration autonome, non un rapport d'incident réel ni une preuve de déploiement d'un SIEM commercial.

Validation nécessaire avant tout usage opérationnel.

<!-- pinkred:signature:start -->
Projet personnel de démonstration technique, développé dans le cadre de ma veille technologique et de ma démarche d'amélioration continue. Les scénarios sont documentés et validés dans un environnement de laboratoire contrôlé.

La validation porte exclusivement sur les scénarios explicitement testés ; les limites, prérequis et éléments non testés restent indiqués dans la documentation.

**Redha Ferdi — Infrastructure & Operations / IT Architecture / Cybersecurity**

**Redha Ferdi | pinkred**
<!-- pinkred:signature:end -->
