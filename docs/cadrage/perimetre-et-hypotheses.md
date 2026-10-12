# Périmètre et hypothèses

## Périmètre Sprint 1

Le Sprint 1 cadre le problème SOC L1, les besoins, les scénarios, les exigences de sécurité, les responsabilités proposées et l'évaluation future. Il crée uniquement des documents et une structure de dépôt.

## Périmètre MVP proposé

- Entrées limitées à JSON/Sysmon Windows, avec données synthétiques ou publiques assainies.
- Recherche future dans MITRE ATT&CK Enterprise et un sous-ensemble de Sigma vérifié.
- Rapport structuré FR/EN, traçable et soumis à revue humaine.
- Cinq scénarios candidats documentés ; benchmark ultérieur de 20 alertes.

## Hors périmètre explicite

- Pipeline RAG, API FastAPI, conteneur Docker, interface Streamlit/Gradio ou installation de dépendances au Sprint 1.
- Remédiation automatique, blocage, suppression, changement de configuration ou accès de production.
- Données internes, secrets, identifiants ou télémétrie non assainie.
- Attribution à un groupe de menace, garantie de détection exhaustive ou remplacement du SOC.

## Hypothèses de travail

| Hypothèse | Statut / impact si invalidée |
| --- | --- |
| Les sources MITRE ATT&CK et Sigma peuvent être consultées et versionnées légalement. | À confirmer ; condition de constitution du corpus. |
| Les 20 alertes pourront être annotées et relues par des humains compétents. | À confirmer ; condition de validité de l'évaluation. |
| Ubuntu 24.04 ou WSL2 ARM64 sera l'environnement de développement commun. | Proposition à confirmer par l'équipe. |
| La confidentialité impose des jeux d'exemples publics/synthétiques. | Hypothèse prudente ; à confirmer avec l'encadrant. |
| L'assistant garde un humain dans la boucle. | Principe de conception proposé, aligné sur le risque opérationnel. |

## Cadre en huit phases

Seules les phases suivantes sont confirmées :

1. **Security Understanding**
8. **Monitoring & Threat Drift**

Les dénominations officielles des phases 2 à 7 ne sont pas connues. Elles ne sont donc pas inventées dans le dépôt et doivent être confirmées par l'encadrant.
