# Cybersecurity Lab | Redha Ferdi

SOC • SIEM • Detection engineering • Threat triage • Incident response

Laboratoire autonome de cybersécurité défensive, conçu pour illustrer l'analyse de journaux, la corrélation d'événements, la qualification d'alertes et le suivi de remédiation. Il complète mon dépôt `Cybersecurity`, consacré à la gouvernance, l'audit et la gestion des risques.

Ce dépôt est une **simulation pédagogique**. Les identités, hôtes, adresses, chronologies et résultats sont fictifs. Il ne contient aucun journal client, secret, données de santé ou outil d'attaque. Les alertes ne constituent pas une preuve de compromission.

## Workflow SOC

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

**Redha Ferdi — Infrastructure & Operations / IT Architecture / Cybersecurity**

## Interface de démonstration

[Ouvrir le tableau de bord](dashboard/index.html) en local après téléchargement du dépôt (double-clic sur le fichier HTML). Aucun serveur, compte, dépendance externe ni accès réseau requis. Les indicateurs utilisent les exemples existants ; les résultats ne représentent pas un système réel.

