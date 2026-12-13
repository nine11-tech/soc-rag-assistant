# S5-09 evidence inventory: what the endpoint receives for each case

Status: **proposed for review** (PR #146, review by Khalid and Hamza). No live
analysis or model call was made: the inventory compares each benchmark event with
the request body that `build_analyze_request()` in `scripts/run_benchmark.py`
builds offline. The shared input contract (`docs/contracts/triage-api.md`) is
unchanged.

**Scope of the review.** The essential-evidence classification
(`essential_omitted` and `essential_basis` in the mapping) was reviewed
semantically by people, against each case's reference file and gold
`min_evidence`. The code does not repeat that judgement: it only checks that the
mapping is consistent and not stale (see "Source of truth"). It cannot prove that
the classification is complete or semantically correct.

## Why

The request contract carries one alert object. The runner converts the single
event of a case with `ingestion.sysmon.parse_sysmon_event` and sends it as
`source: "normalized"`. That conversion keeps only the normalized fields (host,
user, time, event ID, process, LSASS access and network fields). Every other event
field is never received by the endpoint, so a case whose reference needs such a
field cannot be evaluated through this request: it is blocked before dispatch.

## Rule

- **Essential**: an omitted field is essential when the case's gold
  `min_evidence` (`data/benchmark/manifest.csv`) names it or the value it
  carries. A single-event case that loses essential evidence is
  `blocked_evidence_loss` (reason `essential_evidence_not_transmissible`).
- **Cited, not required**: other omitted fields that the reference's evidence
  checks cite. Recorded for transparency, not used for the decision.
- **Multi-event**: a case with more than one event is `blocked_multi_event`
  (reason `multi_event_unsupported_by_contract`, team decision). Its events are
  still described one by one.
- **Null fields** marked "(null)" are null in the event and sent as null, so their
  absence stays visible (for example BM-008 SourceImage, BM-012 User).
- Always dropped and not essential: `Channel` and `Provider` (every event is a
  Sysmon event, identified by its event ID) and `UtcTime` (equal to the submitted
  `TimeCreated` to the second in all 23 events).

Blocked cases are recorded with zero requests and are never counted as attempted
or evaluated. They stay in the benchmark denominator and must be disclosed.

## Source of truth

`docs/evaluation/s5-09-evidence-mapping.json` records, per case, the alert file
and its SHA-256, the reference file and its SHA-256, the gold `min_evidence` value
from `data/benchmark/manifest.csv`, each event's submitted fields (original ->
request field), null fields, omitted fields, the essential and cited omissions
with their basis, and the decision. The mapping also records the pinned
`baseline_sha`. Before any request, the runner re-derives the submitted and
omitted fields from the pinned inputs and refuses to run if the mapping is stale
or a decision does not follow from it. The mapping is stale when the conversion,
the alert, the reference file, the `min_evidence` value or the baseline commit
differs from what was reviewed. A stale mapping must be reviewed again. These
checks cover consistency and staleness only, not completeness or semantic
correctness. `python scripts/run_benchmark.py
--check-evidence-mapping` runs the same check offline. Each run's
`manifest.json` records the mapping's SHA-256 and every case's decision and
dropped fields. Changing an essential field means changing this file, in review.

## Inventory

The block below is generated from the mapping
(`run_benchmark.render_evidence_inventory`) and checked by
`tests/test_run_benchmark_endpoint.py`.

<!-- inventory:start -->
Coverage: 20 planned, 13 eligible, 7 blocked (multi_event_unsupported_by_contract: 3, essential_evidence_not_transmissible: 4).

| Case | Events | Fields sent | Fields dropped | Essential evidence lost | Decision |
| --- | --- | --- | --- | --- | --- |
| BM-001 | 1 | CommandLine, Computer, EventID, Image, ParentImage, TimeCreated, User | Channel, Hashes, IntegrityLevel, Provider, UtcTime | IntegrityLevel | blocked_evidence_loss |
| BM-002 | 1 | CommandLine, Computer, EventID, Image, ParentImage, TimeCreated, User | Channel, Hashes, IntegrityLevel, Provider, UtcTime | Hashes (cited, not required: IntegrityLevel) | blocked_evidence_loss |
| BM-003 | 1 | CommandLine, Computer, EventID, Image, ParentImage, TimeCreated, User | Channel, IntegrityLevel, Provider, UtcTime | no (cited, not required: IntegrityLevel) | eligible |
| BM-004 | 1 | CommandLine, Computer, EventID, Image, ParentImage, TimeCreated, User | Channel, IntegrityLevel, Provider, UtcTime | no (cited, not required: IntegrityLevel) | eligible |
| BM-005 | 2 | E1 (EID 10): CallTrace, Computer, EventID, GrantedAccess, SourceImage, SourceUser, TargetImage, TimeCreated; E2 (EID 11): Computer, EventID, TimeCreated | E1 (EID 10): Channel, Provider, UtcTime; E2 (EID 11): Channel, Provider, TargetFilename, UtcTime | TargetFilename | blocked_multi_event |
| BM-006 | 1 | Computer, EventID, GrantedAccess, SourceImage, SourceUser, TargetImage, TimeCreated | Channel, Provider, UtcTime | no | eligible |
| BM-007 | 1 | Computer, EventID, GrantedAccess, SourceImage, SourceUser, TargetImage, TimeCreated | Channel, Provider, UtcTime | no | eligible |
| BM-008 | 1 | Computer, EventID, GrantedAccess, SourceImage (null), SourceUser (null), TargetImage, TimeCreated | Channel, Provider, UtcTime | no | eligible |
| BM-009 | 1 | CommandLine, Computer, EventID, Image, ParentImage, TimeCreated, User | Channel, IntegrityLevel, Provider, UtcTime | no (cited, not required: IntegrityLevel) | eligible |
| BM-010 | 1 | CommandLine, Computer, EventID, Image, ParentImage, TimeCreated, User | Channel, Provider, UtcTime | no | eligible |
| BM-011 | 1 | CommandLine, Computer, EventID, Image, ParentImage, TimeCreated, User | Channel, Provider, UtcTime | no | eligible |
| BM-012 | 1 | CommandLine, Computer, EventID, Image, ParentImage (null), TimeCreated, User (null) | Channel, Provider, UtcTime | no | eligible |
| BM-013 | 2 | E1 (EID 3): Computer, DestinationIp, DestinationPort, EventID, Image, Initiated, Protocol, SourceIp, TimeCreated, User; E2 (EID 3): Computer, DestinationIp, DestinationPort, EventID, Image, Initiated, Protocol, SourceIp, TimeCreated, User | E1 (EID 3): Channel, Provider, UtcTime; E2 (EID 3): Channel, Provider, UtcTime | no | blocked_multi_event |
| BM-014 | 1 | Computer, DestinationPort, EventID, Image, Initiated, Protocol, SourceIp, TimeCreated, User | Channel, Provider, SourceHostname, UtcTime | SourceHostname | blocked_evidence_loss |
| BM-015 | 1 | Computer, DestinationIp, DestinationPort, EventID, Image, Initiated, Protocol, TimeCreated, User (null) | Channel, Provider, UtcTime | no | eligible |
| BM-016 | 1 | Computer, DestinationHostname, DestinationIp, DestinationPort, EventID, Image, Initiated, Protocol, TimeCreated, User | Channel, Provider, UtcTime | no | eligible |
| BM-017 | 2 | E1 (EID 1): CommandLine, Computer, EventID, Image, ParentImage, TimeCreated, User; E2 (EID 1): CommandLine, Computer, EventID, Image, ParentImage, TimeCreated, User | E1 (EID 1): Channel, Provider, UtcTime; E2 (EID 1): Channel, Provider, UtcTime | no | blocked_multi_event |
| BM-018 | 1 | Computer, EventID, TimeCreated, User | Channel, Details, EventType, Provider, TargetObject, UtcTime | Details, TargetObject | blocked_evidence_loss |
| BM-019 | 1 | CommandLine, Computer, EventID, Image, ParentImage, TimeCreated, User | Channel, Provider, UtcTime | no | eligible |
| BM-020 | 1 | CommandLine, Computer, EventID, Image, ParentImage, TimeCreated, User | Channel, Provider, UtcTime | no | eligible |
<!-- inventory:end -->

## Option for the team (not adopted)

The contract already accepts `source: "sysmon"`, an alert object with no field
validation (section 3.1); PR #143 uses it with the `System` fields and
`EventData` merged into one flat object. Checked offline on BM-001, BM-002, BM-014
and BM-018:

- every original field reaches the generation step as an observed fact
  (IntegrityLevel, Hashes, SourceHostname, TargetObject, Details included),
  because generation reads every leaf of the alert;
- retrieval still searches only the query fields of `src/api/retriever.py`
  (Image, CommandLine, ParentImage, DestinationPort...). BM-018 has none, so its
  retrieval query would be empty under both request shapes;
- the analysis path differs: `normalized` goes through the triage orchestrator,
  `sysmon` through the flat-field query.

Switching would change what the model sees for every case and the comparability
with #113, so this PR does not switch. The team (API and benchmark owners, #134)
decides between: keeping `normalized` and the blocked cases above, or using
`sysmon` for the evaluated run, with a new mapping and review.
