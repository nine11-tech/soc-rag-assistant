# Plan éditorial et jalons

Version préparatoire du 14 décembre 2026. Encadrant confirmé par Khalid : Aimad Qazdar. La répartition est une proposition, pas un accord déjà obtenu.

## Consigne et plafond

Le professeur demande un rapport académique imprimé mardi à partir de 10h, et sur Classroom : rapport, dataset, notebook du code d'entraînement du modèle, code de déploiement et tutoriel vidéo de démonstration. Avec le contexte transmis, l'échéance est le **mardi 15 décembre 2026 à partir de 10h, Africa/Casablanca**. Le nombre d'exemplaires et la reliure restent à confirmer ; aucun dépôt externe n'est effectué ici.

Khalid impose 30 pages maximum. Par hypothèse prudente annoncée, on compte toutes les pages physiques : garde, liminaires, bibliographie et annexes éventuelles. Le professeur n'a pas précisé ce périmètre dans le message fourni. Cible 28, réserve 2 ; pas de réduction artificielle des marges ou de la police. Le brouillon n'a pas à remplir la cible tant que les preuves manquent.

## Budget après modularisation

Le sommaire actuel occupe deux pages : le budget est adapté à sept fichiers d'auteur.

| Bloc | Budget cible |
| --- | ---: |
| Garde | 1 |
| Remerciements/statut + résumés FR/EN | 2 |
| Sommaire + listes combinées | 3 |
| Khalid : problématique + ingestion + cas démo | 3 |
| Anass : état de l'art + corpus/provenance | 2 |
| Abdelhak : RAG + génération + limites matérielles | 4 |
| Abderrahmane : application et déploiement | 2 |
| Mohamed : UI et parcours | 1 |
| Hamza : protocole, résultats et monitoring | 3 |
| Abdelaziz : dataset, sécurité et validité | 3 |
| Conclusion | 1 |
| Bibliographie finale | 2 |
| Marge interne d'ajustement | 1 |
| **Total cible** | **28** |

Pas d'annexe volumineuse : pointer vers les artefacts versionnés. Si une partie dépasse, supprimer répétitions et captures redondantes avant toute adaptation graphique.

## Jalons proposés, à rebours de la remise

H = mardi 15 décembre 2026, 10h Casablanca. Ces jalons sont proposés, sans présumer de la disponibilité des membres.

1. H-14 (lundi 20h) : confirmer les propriétaires, le nom complet de Mohamed, les preuves et le périmètre du notebook. Anass vérifie l'articulation avec #171.
2. H-11 (lundi 23h) : commit de chaque auteur sur la branche commune, références/figures attribuées, aucun chiffre sans artefact ; limites non résolues maintenues explicitement.
3. H-9 (mardi 01h) : relectures croisées ML-SecOps et Dev-QA ; Khalid assemble séquentiellement et vérifie les faits/citations FR/EN.
4. H-3 (mardi 07h) : gel éditorial après validation des parties, compilation propre, rendu de toutes les pages, liens et plafond ; décider si le document est prêt à imprimer. Si un jalon est déjà dépassé, replanifier sans supprimer les contrôles.
5. H-2 (mardi 08h) : impression et vérification d'un exemplaire ; nombre et reliure selon confirmation. Préserver une marge de déplacement.
6. H (mardi 10h) : remise imprimée. Dépôt Classroom séparé après vérification des cinq livrables et instruction de Khalid ; aucune heure limite Classroom n'a été fournie.

## Notebook authentique

Khalid confirme : **aucun entraînement réalisé et aucun notebook d'entraînement** ; RAG avec modèles d'embeddings et LLM préentraînés. Il propose de construire un notebook retraçant les étapes réelles : préparation du corpus, indexation, évaluation de la recherche et calibration du gate.

Spécification proposée au propriétaire Data/ML : titre exact « Préparation et évaluation de la chaîne RAG » ; commit, versions et licences ; cellules exécutables correspondant au code existant ; empreintes des entrées, graines et paramètres ; résultats authentiques et échecs conservés. Distinguer calibration sur un jeu de développement et mesure finale ; ne pas ajuster puis annoncer un score final sur les mêmes cas. Ce notebook n'est ni fabriqué ni livré dans ce squelette, et son existence future ne satisfait pas automatiquement la demande d'entraînement. Faire clarifier l'équivalence auprès du professeur.
