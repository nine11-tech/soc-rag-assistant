# Code source

Cette arborescence sépare les frontières fonctionnelles de l'application. Le
Sprint 2 ajoute le schéma Pydantic d'alerte normalisée et son parseur Sysmon,
le normaliseur local MITRE ATT&CK Enterprise, puis l'index de connaissances
S2-11 (chunks, embeddings MiniLM, ChromaDB et smoke tests). Aucun service API,
génération de rapport ou interface n'est encore implémenté.

En parallèle, `api/` contient une API FastAPI avec des moteurs factices
(pipeline, chat et recherche `/retrieve` sur un petit corpus fixe), et `ui/` une
interface Streamlit qui l'appelle uniquement en HTTP.

- `ingestion/` : modèles de normalisation et lecture des alertes Sysmon.
- `knowledge_base/` : parsing STIX, provenance, export ATT&CK, chunks, embeddings et index ChromaDB ; les règles Sigma restent `metadata_only` tant que leur YAML n'est pas épinglé.
- `retrieval/` : recherche documentaire future ; les primitives de requête et la provenance sont déjà dans `knowledge_base/indexing/`.
- `generation/` : adaptateur local llama.cpp (S4-01), JSON validé, désactivé par défaut ; prompt de rapport fondé sur les preuves et schéma de sortie du modèle (S4-02, `generation/prompts/`), sans accès réseau ; intégration API séparée. Configuration et contrôle manuel : `docs/generation/provider.md` et `docs/evaluation/s4-02-prompt-evaluation.md`.
- `guardrails/` : validation, sécurité et garde-fous.
- `api/` : API FastAPI (`main.py`), contrat de rapport v0.2 et de chat (`schemas.py`), `FakePipeline` (`pipeline.py`), `FakeChat` (`chat.py`), recherche `/retrieve` avec `FakeRetriever` (`retriever.py`, corpus factice `fake_corpus.py`), limites et format d'erreur (`settings.py`, `limits.py`, `errors.py`). Contrat complet : `docs/contracts/triage-api.md`.
- `ui/` : interface de chat Streamlit (`app.py`), logique de conversation testable — une requête à la fois, question et réponse enregistrées ensemble (`conversation.py`), fonctions testables sans Streamlit (`helpers.py`), feuille de style statique (`style.py`) et libellés FR/EN (`i18n/`).
