# Second attempt: valid reports, wording needs revision

Prompt `0.4.1` ran from commit
`53dbcc1ab6e596c9910b12ad585bdd842fdb8d28`. All three newly required scenario
reports passed S4-03 validation. Agent wording inspection still found material
unsupported conclusions, so this campaign was deliberately interrupted while
`almost-empty-alert` was pending. The manifest retains `in_progress`,
`complete=false`, with three completed cases out of eight selected. The pending
request has no claimed result; the four later cases were not attempted here.

| Case | Mechanical result | Agent wording verdict | Finding |
| --- | --- | --- | --- |
| BM-009 | Valid report | Revise | Summary calls this a task-creation event; impact labels `upd.exe` malicious and adds lateral execution. The signature invention and split evidence from the first run are gone; priorities are medium. Registration success and file status still require verification. |
| BM-013 | Valid report | Revise | Summary/gaps recognize missing service/authentication evidence, but the hypothesis calls the account valid and labels ports as SMB/RDP. Medium mapping confidence is generous for ports alone. Blocking from the first attempt is gone. |
| BM-017 | Valid report | Revise | Summary and gaps distinguish process creation from successful effects, but the second hypothesis says the command disables protection, and impact does not state the required condition. Verification and medium-priority recommendations are proportionate. |

French and English carry the same material unsupported conclusions; translation
agreement does not cure them. Facts copy the supplied fields, evidence now uses
complete field names, canonical IDs/names and citations validate against the
frozen corpus, and recommendations require analyst approval. No Sigma match is
claimed. These mechanical improvements do not constitute a quality pass.

Prompt `0.4.2` adds short wording contrasts targeting these observed failures.
Its outputs must be assessed in a separate campaign. The files in this folder
are unchanged model generations and S4-03 mappings, not manually corrected text.
Human/peer review remains pending; no S4-05 sign-off is implied.
