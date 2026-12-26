# Case SOC-001 — activité de compte inhabituelle (fictif)

## Résumé
Le laboratoire signale quatre alertes portant sur la même identité et le même hôte. Leur rapprochement justifie une investigation prioritaire, mais ne prouve pas une intrusion.

| Heure UTC | ID | Observation |
|---|---|---|
| 09:00–09:04:30 | E002–E006 | Série de cinq authentifications échouées |
| 09:05 | E007 | Authentification réussie |
| 09:06 | E008 | Événement de changement de groupe privilégié |
| 09:07–09:10 | E009–E010 | 105 MiB cumulés vers une destination externe |
| 09:11 | E011 | 10 MiB vers une autre destination, contexte complémentaire |

### Hypothèses à départager
- Activité administrative légitime, ticket de maintenance et transfert métier autorisé.
- Erreur de configuration d'un client, suivi d'une session normale.
- Utilisation non autorisée du compte et tentative d'accès ou transfert de données.

### Investigation et collecte
1. Préserver les événements et les métadonnées des sources ; identifier les incohérences horaires.
2. Corréler authentification, identité, poste, groupe, session et transfert.
3. Vérifier la demande de changement, le responsable métier, la destination et les droits.
4. Si l'hypothèse d'incident se confirme, solliciter le propriétaire du système et le responsable sécurité pour contenir la session ou la communication selon les procédures autorisées.
5. Contrôler le retour à l'état attendu ; réévaluer les règles et documenter les faux positifs.

### Statut
Indéterminé : le jeu de données ne contient pas les preuves nécessaires pour confirmer les hypothèses, ni une validation métier. Aucun utilisateur n'a réellement été bloqué. La simulation ne démontre ni exfiltration ni compromission.

### Fiche de suivi
| Action | Responsable proposé | Preuve attendue |
|---|---|---|
| Qualifier l'alerte | Analyste SOC | Chronologie et hypothèses |
| Vérifier le changement | IAM / propriétaire | Ticket et habilitation |
| Vérifier le transfert | Réseau / métier | Flux autorisé ou anomalie |
| Décider d'une remédiation | RSSI et exploitation | Décision documentée |
| Clôturer et améliorer | SOC | Écarts et règles ajustées |
