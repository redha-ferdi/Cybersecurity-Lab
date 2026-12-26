# Catalogue de détection

| ID | Critère | Faux positifs possibles | Contrôle d'investigation |
|---|---|---|---|
| D001 | 5 échecs consécutifs dans une fenêtre glissante de 5 min, identité/hôte/IP identiques | Erreur utilisateur, ancien secret d'un service, client mal configuré | Comparer identité, origine, contexte MFA et historique |
| D002 | Succès dans les 10 min du dernier groupe d'échecs répondant à D001 ; réinitialisation après succès | Utilisateur retrouve son mot de passe, dépannage autorisé | Valider session, identité et changement de contexte |
| D003 | Événement d'ajout à un groupe privilégié | Intervention légitime, procédure de maintenance, automatisation autorisée | Vérifier ticket, identité agissante et groupe concerné |
| D004 | Somme ≥ 100 MiB sortants en 10 min, même acteur/hôte/IP/destination externe | Transfert autorisé, export métier, sauvegarde externe | Valider destination, classification, politique DLP et volumétrie habituelle |

La zone de destination est un champ fourni par le journal fictif ; aucune inférence à partir de l'adresse IP n'est effectuée. Un véritable SIEM doit enrichir ces données à partir d'une source réseau fiable.

Les règles sont volontairement simples et ne couvrent pas les comptes distribués, l'ensemble des variations d'authentification ni les transferts fractionnés entre destinations. La taille des fenêtres et le regroupement doivent être calibrés sur des données de référence. Les alertes dédupliquées ne suppriment pas les événements sources. L'exécution sur un petit ensemble de fichiers locaux n'est pas représentative du débit d'un SIEM de production.
