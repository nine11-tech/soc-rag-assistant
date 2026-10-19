# Tests

Les tests unitaires du normaliseur ATT&CK utilisent un petit fixture STIX explicitement synthétique : `python -m unittest discover -s tests -p 'test_knowledge_base_ingest.py' -v`. Ils ne constituent pas le benchmark de 20 alertes SOC, dont le protocole est décrit dans `docs/evaluation/` ; aucun résultat de benchmark n'est déclaré.
