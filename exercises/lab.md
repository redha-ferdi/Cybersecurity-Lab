# Exercices pratiques

## A — Triage
Exécuter le laboratoire. Combien d'événements et d'alertes ? Repérer la règle qui permet de prioriser une série d'échecs suivie d'un succès.

## B — Investiguer en SQL
Ouvrir la base avec un outil SQLite local. Exécuter les requêtes de la section investigations. Relever les identifiants sources de chaque alerte et le volume par destination.

## C — Faux positifs
Pourquoi le transfert interne de 250 MiB ne déclenche-t-il pas D004 ? Pourquoi la réussite de demo.staff n'est-elle pas D002 ?

## D — Validation de la règle
Dans une copie du jeu fictif, changer l'heure de E006 de façon à la placer à plus de cinq minutes de E002 et E003 tout en restant avant E007 (par exemple 09:06:00 et décaler E007 à 09:07:00). Relancer vers de nouveaux chemins. Observer l'effet sur D001 et D002.

## Corrigé
- A : 14 événements ; 4 alertes ; D002 fournit un signal de corrélation.
- B : D001 E002–E006 ; D002 E002–E007 ; D003 E008 ; D004 E009–E010. Destination 198.51.100.20 : 105 MiB ; 203.0.113.8 : 10 MiB.
- C : D004 ne couvre que la zone externe ; demo.staff n'a pas atteint le seuil d'échecs.
- D : aucun groupe de cinq échecs dans une fenêtre de cinq minutes ; D001 et D002 ne sont plus déclenchées. La chronologie alternative est une expérience, pas un événement réel.
