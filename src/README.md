# Code source

Cette arborescence réserve les frontières prévues pour l'application. Seuls `api/` et `ui/` contiennent du code exécutable pour l'instant : un squelette FastAPI avec un pipeline factice, et une interface Streamlit qui l'appelle en HTTP.

- `ingestion/` : réception et lecture des alertes.
- `knowledge_base/` : préparation des connaissances MITRE/Sigma.
- `retrieval/` : recherche documentaire future.
- `generation/` : génération contrôlée de rapports.
- `guardrails/` : validation, sécurité et garde-fous.
- `api/` : API FastAPI (`main.py`), contrat de rapport v0 et de chat (`schemas.py`), interface de pipeline avec `FakePipeline` (`pipeline.py`) et moteur de chat avec `FakeChat` (`chat.py`).
- `ui/` : interface de chat Streamlit (`app.py`), logique de conversation testable — une requête à la fois, question et réponse enregistrées ensemble (`conversation.py`), fonctions testables sans Streamlit (`helpers.py`), feuille de style statique (`style.py`) et libellés FR/EN (`locales/`).
