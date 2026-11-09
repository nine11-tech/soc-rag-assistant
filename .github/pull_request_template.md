<!--
Titre : tous les identifiants de ticket, puis un résumé court.
Exemples : "[S2-13] Contrôles CI et processus de PR", "[S6-01][S3-14] Docker Compose".
-->

## Ticket(s)

- Ticket(s) : S?-??
- Issue(s) à fermer **à la main** après la fusion dans `dev` : #

## Changements

-

## Vérifications

- [ ] Branche de base = `dev` (seule la PR de livraison `dev` → `main` vise `main`)
- [ ] Le titre contient **tous** les identifiants de ticket concernés
- [ ] Contrôles GitHub verts : `quality`, `secret-scan`, `compose-health`
- [ ] Contrôles locaux passés (commande Docker de `infra/README.md`) : 0 échec, 1 test ignoré (Sigma)
- [ ] Aucun secret, `.env`, jeton, index (`data/index/`), source téléchargée (`data/sources/`) ni jeu de données privé ; données synthétiques uniquement
- [ ] Aucune ligne `Co-Authored-By` ni « Generated with » dans les commits, la PR ou les fichiers
- [ ] API ou rapport modifié : `python scripts/contract_examples.py --write` lancé et section 10 de `docs/contracts/triage-api.md` complétée
- [ ] `requirements.txt` ou image de base modifié : `constraints.txt` régénéré (`infra/README.md`)
- [ ] `src/ingestion/`, `src/knowledge_base/` et leurs tests non modifiés, ou relus par leur propriétaire (équipe Data/ML)
- [ ] Documentation à jour (`README.md`, `CLAUDE.md`, `infra/README.md`, `tests/README.md`)

## Après la fusion dans `dev`

- [ ] Fermer les issues à la main : « Closes #… » ne ferme une issue que lors d'une fusion dans la branche par défaut (`main`)
