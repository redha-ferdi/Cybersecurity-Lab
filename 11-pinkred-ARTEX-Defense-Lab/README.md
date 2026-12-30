# pinkred ARTEX Defense Lab — Redha Ferdi

**Infrastructure & Operations / IT Architecture / Cybersecurity**

*RSSI · Cyber Threat Intelligence · Sécurité opérationnelle · Détection d'activités agentiques*

Module indépendant de veille cyber et validation défensive, consacré aux risques des frameworks de pentest agentiques comme ARTEX. Ce n'est pas ARTEX, ni un fork, ni une réimplémentation de son moteur d'attaque. Aucun logiciel ARTEX, payload, scanner réseau ou identifiant réel n'est inclus.

## Architecture

```mermaid
flowchart LR
   A[Signaux synthétiques] --> B[Validation des événements]
   B --> C[Corrélation Python]
   C --> D[Alertes et preuves]
   D --> E[Playbooks existants]
   D --> F[Dashboard et rapport JSON]
   D -. facultatif .-> G[Revue IA Ollama]
   G --> H[Validation humaine]
   E --> H
```

| Couche | Rôle |
|---|---|
| [data](data/) | 10 scénarios fictifs, dont 4 négatifs |
| [rules](rules/catalog.json) | 5 règles de corrélation propres au laboratoire |
| [src](src/artex_defense.py) | Normalisation, corrélation et génération de rapports |
| [playbooks](playbooks/README.md) | Triage et références Cybersecurity |
| [reports](reports/) | Rapport de référence et tableau de bord |
| [docs](docs/) | Veille ARTEX, limites et plan de réponse |
| [tests](tests/) | 16 tests automatisés |

## Exécuter sur Windows

Python 3.10+ ; bibliothèque standard. Dans ce dossier :

```cmd
python src/artex_defense.py --open
python -m unittest discover -s tests -v
```

Ou double-cliquer sur `launch-artex.bat`. Les rapports sont créés dans `runs/`, ignorés par Git. Une nouvelle exécution ne remplace pas un rapport existant.

## Règles de laboratoire

| ID | Corrélation | Playbook proposé |
|---|---|---|
| ARX-001 | Anomalies Web répétées | PB-014 |
| ARX-002 | Identité et modification de droits | PB-002 / PB-004 |
| ARX-003 | Accès sensible et signal réseau | PB-011 |
| ARX-004 | Signaux Web, identité et endpoint | PB-002 / PB-008 |
| ARX-005 | Alerte endpoint et droits sensibles | PB-004 / PB-008 |

Les signaux sont **déjà classifiés** dans le jeu fictif ; le moteur corrèle ces signaux par entité et fenêtre. Les seuils de démonstration ne sont pas des IOC d'ARTEX. Un résultat ne prouve ni exploitation, ni usage d'IA, ni attribution à ARTEX. Les détections doivent être vérifiées sur les vrais journaux et ajustées à l'environnement avant usage opérationnel.

## Revue IA locale facultative

Le rapport contient les preuves et règles ; le programme produit également `soc-review-prompt.txt`. Si Ollama fonctionne localement et qu'un modèle est déjà installé, consulter `ollama list` puis exécuter :

```cmd
python src/artex_defense.py --ollama-model NOM_DU_MODELE_LOCAL --open
```

La requête est limitée à l'API sur 127.0.0.1:11434, sans outil d'exécution ou action système. Choisir un modèle effectivement local, sans transfert cloud ; la configuration du serveur Ollama reste sous contrôle de l'utilisateur. Le texte IA est sauvegardé séparément, ne modifie ni les scores ni les alertes et exige une revue humaine. Le contrat local a été validé avec un double de test ; aucun LLM réel n'a été exécuté dans notre environnement.

## Validation réelle de ce module

- 16 tests Python réussis.
- 10 scénarios synthétiques validés, 8 alertes attendues obtenues, aucun écart sur les contrôles négatifs.
- [Rapport JSON de référence](reports/reference-report.json) · [dashboard HTML](reports/dashboard.html) (à ouvrir localement).
- Pas de test ARTEX réel, de moteur commercial SIEM, d'attribution, ni de métrique de détection en production. Le rendu HTML a été généré, pas testé dans un navigateur réel.

## Références de veille

- [Microsoft Security Blog — ARTEX, 25 novembre 2026](https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/)
- [Agence du Numérique en Santé — risque lié à ARTEX pour la santé](https://esante.gouv.fr/produits-services/cybersecurite/cyberveille/ressources/artex-l-ia-agentique-accelere-les-operations-cyber-un-risque-surveiller-pour-le-secteur-de-la-sante)
- [Ollama — API generate](https://docs.ollama.com/api/generate)

Projet personnel de démonstration technique, développé dans le cadre de ma veille technologique et de ma démarche d'amélioration continue. Les scénarios sont documentés et validés dans un environnement de laboratoire contrôlé.

La validation porte exclusivement sur les fixtures testées.

**Redha Ferdi | pinkred**
