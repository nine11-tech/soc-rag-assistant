# Code source

Cette arborescence sépare les frontières fonctionnelles de l'application. Le
Sprint 2 ajoute le schéma Pydantic d'alerte normalisée et son parseur Sysmon,
ainsi que le normaliseur local MITRE ATT&CK Enterprise. Ce dernier exporte des
techniques et sous-techniques validées en JSONL ; il ne calcule pas
d'embeddings et n'implémente ni recherche ni application RAG.

En parallèle, `api/` contient une API FastAPI avec des moteurs factices
(pipeline, chat et recherche `/retrieve` sur un petit corpus fixe), et `ui/` une
interface Streamlit qui l'appelle uniquement en HTTP.

- `ingestion/` : modèles de normalisation et lecture des alertes Sysmon.
- `knowledge_base/` : parsing STIX, provenance et export ATT&CK ; intégration Sigma à venir après sélection de règles.
- `retrieval/` : recherche documentaire future.
- `generation/` : génération contrôlée de rapports.
- `guardrails/` : validation, sécurité et garde-fous.
- `api/` : API FastAPI (`main.py`), contrat de rapport v0.2 et de chat (`schemas.py`), `FakePipeline` (`pipeline.py`), `FakeChat` (`chat.py`), recherche `/retrieve` avec `FakeRetriever` (`retriever.py`, corpus factice `fake_corpus.py`), limites et format d'erreur (`settings.py`, `limits.py`, `errors.py`). Contrat complet : `docs/contracts/triage-api.md`.
- `ui/` : interface de chat Streamlit (`app.py`), logique de conversation testable — une requête à la fois, question et réponse enregistrées ensemble (`conversation.py`), fonctions testables sans Streamlit (`helpers.py`), feuille de style statique (`style.py`) et libellés FR/EN (`i18n/`).
