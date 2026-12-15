# Third-party and data attribution inventory

Checked against the repository manifests on 2026-12-14. This is an inventory
for release preparation, not a complete license audit, a grant of rights, or
permission to redistribute external assets. Preserve upstream notices and
check the exact pinned artifact before copying or packaging it.

## Project materials

| Material | Repository evidence | Current disposition |
| --- | --- | --- |
| Project source code and synthetic fixtures | No repository-level LICENSE or NOTICE file is tracked. data/manifest.yml describes the synthetic examples as project-authored and says the project license is to be confirmed. | Project license and reuse terms are unresolved. Do not infer permission to redistribute from the private repository or from third-party licenses. |
| Synthetic benchmark and demo alerts | data/benchmark/ and data/samples/; the fixtures are described as synthetic. | No production telemetry is intended. Preserve synthetic labeling and do not attribute the project's authored fixtures to upstream vendors. Project reuse terms remain unresolved with the project license. |

## Pinned external sources and runtime assets

| Component | Pinned identity and source | License / attribution handling |
| --- | --- | --- |
| MITRE ATT&CK Enterprise | v20.0; SHA-256 2339a3c36353d5ee2c07e98af3fafbf00761e0e3979ede06402657445b7b4278; see [data manifest](../../data/manifest.yml). | The manifest identifies MITRE's custom Terms of Use and links the exact LICENSE.txt. If ATT&CK material is copied or redistributed, reproduce its copyright designation and license and do not imply MITRE endorsement. The raw source bundle is not tracked in Git. |
| SigmaHQ selected rules | Commit f083329893e4f44869bf7d283c7aa001ad86a0cd; five selected rules and per-file digests in [Sigma manifest](../../data/sigma/manifest.yml). | The source describes Detection Rule License 1.1, and individual rules may carry their own license metadata. Inspect the exact rule and preserve all required notices before any rule text is copied or redistributed. The selected rule YAML files are not tracked in Git. |
| Qwen3-4B-Instruct-2507 GGUF | Revision a06e946bb6b655725eafa393f4a9745d460374c9; file SHA-256 3605803b982cb64aead44f6c1b2ae36e3acdb41d8e46c8a94c6533bc4c67e597; see the [provider guide](../generation/provider.md). | The weights are provisioned outside the repository. Verify the model repository's license and required notices at the pinned revision before redistribution; the hash and model card do not establish redistribution rights. |
| llama.cpp runtime image | Digest sha256:7751a6c0dc3d019c231d42678abbb0fac1a13a24c17c956109ed27533139f280; see the [provider guide](../generation/provider.md). | The image is pulled by digest and is not committed to Git. Its component notices/SBOM have not been assembled into this repository's release materials. |
| MiniLM embedding model and Chroma cache | all-MiniLM-L6-v2, provisioned in the local Chroma cache; see the [real deployment runbook](../runbooks/real-deployment.md). | Model/cache files are outside the repository. Verify and record the upstream model license and exact artifact identities before bundling or redistributing them. |
| Python dependencies | Direct requirements in [requirements.txt](../../requirements.txt), transitive pins in [constraints.txt](../../constraints.txt). | Versions are pinned, but a dependency license/SBOM report is not yet part of the release receipt. Generate and review it for the exact release environment before redistribution. |

## Sources not included

data/manifest.yml records OTRF Security-Datasets and Splunk Attack Data as
potential sources, but no dataset artifact was selected or downloaded for this
release. Do not list them as included datasets or use their repository-level
license metadata as a substitute for artifact-level review.

## Release gate

Before publishing an archive, image, or other redistributed package:

1. Decide and add the project license and any project-authored asset terms.
2. Resolve the exact license and notice requirements for every bundled model,
   source, runtime component, and dependency; attach the corresponding notices
   or record why the component is not bundled.
3. Record the included files, pinned revisions, hashes, notices, reviewer, and
   release commit in the release receipt.

Until those steps are complete, describe the project as a private academic
prototype and do not claim that this inventory is a complete clearance.
