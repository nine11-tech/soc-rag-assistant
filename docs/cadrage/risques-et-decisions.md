# Risques et décisions ouvertes

## Registre initial des risques

| Risque | Effet possible | Mesure proposée | Statut |
| --- | --- | --- | --- |
| Hallucination ou mapping ATT&CK non justifié | Mauvaise qualification et perte de confiance | Ancrage, provenance, validation déterministe, abstention et revue humaine | À concevoir et mesurer |
| Injection de prompt via champ de log | Détournement de la réponse | Traiter les logs comme données, séparer contexte/instructions, tests adversariaux | À concevoir et mesurer |
| Faux positif / activité légitime | Escalade ou recommandation disproportionnée | Alternatives bénignes, seuil de preuve, confiance et analyste dans la boucle | À évaluer |
| Corpus ou règles obsolètes | Mappings non fiables | Versionner les sources et revoir les règles Sigma individuellement | À planifier |
| Données sensibles | Fuite de télémétrie ou d'identifiants | Données synthétiques/publiques, `.gitignore`, contrôle d'accès futur | Actif dès Sprint 1 |
| Benchmark trop restreint ou biaisé | Métriques peu généralisables | Répartition scénarios/bénins/ambigus, annotation humaine et limites publiées | À définir |
| Accès modèle / coût / latence | Démonstration impossible ou lente | Définir environnement et budget avec l'encadrant | À décider |

## Décisions en attente de validation

| Décision | Options / question | Décideur attendu |
| --- | --- | --- |
| Phases 2 à 7 | Noms officiels non fournis : demander la nomenclature du framework | Encadrant |
| Magasin vectoriel | ChromaDB ou Qdrant, sur critères de simplicité, persistance et démonstration | Équipe + encadrant |
| Modèle et hébergement | Local, API approuvée, contraintes de confidentialité et de coût | Encadrant + équipe |
| Format du rapport | JSON, Markdown, ou double sortie | Encadrant + équipe |
| Règles Sigma | Sélection, version et méthode de vérification | Équipe SecOps + encadrant |
| Critères d'échec critique | Grille exacte pour le benchmark de 20 alertes | Équipe + relecteur humain |
| Répartition finale | Propositions par binôme et rôle d'Abdo | Équipe |

## Décisions déjà respectées par le cadrage

- Aucun secret, jeu de données privé ou télémétrie réelle n'est ajouté au dépôt.
- Aucune phase intermédiaire du framework n'est nommée sans confirmation.
- Aucun résultat de sécurité, d'évaluation ou d'implémentation n'est déclaré obtenu.
