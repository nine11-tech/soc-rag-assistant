# Tests

Les tests unitaires accompagnent chaque fonctionnalité. Les fixtures sous
`tests/fixtures/` doivent rester publiques ou synthétiques et assainies.

Les tests du normaliseur ATT&CK utilisent un fixture STIX explicitement
synthétique : `python -m unittest discover -s tests -p 'test_knowledge_base_ingest.py' -v`.

Le ticket S2-03 fournit trois fixtures d'alerte normalisée : valide, incomplète
et invalide. Elles vérifient la distinction entre données absentes et données
malformées.

Le parseur Sysmon utilise des fixtures synthétiques et se teste avec
`python -m unittest discover -s tests -p 'test_sysmon_parser.py' -v`.

Le benchmark de 20 alertes et son protocole sont décrits dans
`docs/evaluation/` ; aucune exécution ni résultat officiel n'est encore
disponible.
