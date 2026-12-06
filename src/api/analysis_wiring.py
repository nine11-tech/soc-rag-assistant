"""Construct grounded analysis from local, validated dependencies."""

from pathlib import Path

from generation.provider import LLMProvider
from guardrails.mitre_ids import TechniqueValidator
from guardrails.provenance import check_report_provenance
from knowledge_base.indexing.embeddings import Embedder
from knowledge_base.paths import MITRE_SOURCE_MANIFEST
from knowledge_base.sources import SHA256_RE
from retrieval.dense import ActiveIndex, DenseRetrievalError, DenseRetriever

from .analyze import GroundedAnalysis
from .schemas import BilingualText
from .settings import ReportGeneration


def _index_limitations(active: ActiveIndex, corpus: TechniqueValidator) -> list[BilingualText]:
    if not active.attack_version or (
        active.attack_version != active.attack_version.strip()
        or active.attack_version != corpus.version
    ):
        raise DenseRetrievalError("Active index ATT&CK version does not match the pinned corpus")
    if (
        active.attack_sha256 is None
        or SHA256_RE.fullmatch(active.attack_sha256) is None
        or active.attack_sha256 != corpus.corpus_sha256
    ):
        raise DenseRetrievalError("Active index ATT&CK checksum does not match the pinned corpus")
    if active.status not in ("active_full", "active_partial") or active.smoke_passed is not True:
        raise DenseRetrievalError("Grounded analysis requires an active, smoke-tested index")

    partial = active.status == "active_partial"
    content = active.sigma_content
    if content is None and not partial:
        return []
    if not isinstance(content, dict):
        raise DenseRetrievalError("Active index is missing Sigma content coverage metadata")
    total = content.get("rule_count")
    full = content.get("full_count")
    if (
        type(total) is not int
        or type(full) is not int
        or not 0 <= full <= total
        or (full < total) != partial
        or content.get("status") != ("partial" if partial else "full")
    ):
        raise DenseRetrievalError("Active index has inconsistent Sigma content coverage metadata")
    if active.sigma_source is not None and "rule_count" in active.sigma_source:
        source_total = active.sigma_source["rule_count"]
        if type(source_total) is not int or source_total != total:
            raise DenseRetrievalError("Active index Sigma coverage disagrees with the source count")
    if not partial:
        return []
    return [
        BilingualText(
            fr=f"Couverture Sigma partielle. L'index contient le contenu complet de "
            f"{full} règles sur {total}.",
            en=f"Partial Sigma coverage. The index contains complete content for "
            f"{full} of {total} rules.",
        )
    ]


def build_grounded_analysis(
    *,
    provider: LLMProvider,
    embedder: Embedder,
    timeout_seconds: float,
    concurrency: int = 1,
    active_path: Path | None = None,
    corpus_manifest_path: Path = MITRE_SOURCE_MANIFEST,
    index_root: Path | None = None,
    report_generation: ReportGeneration = "full",
) -> GroundedAnalysis:
    """Validate the pinned corpus and selected index before constructing the service."""
    corpus = TechniqueValidator.from_pinned_corpus(corpus_manifest_path)
    limitations = [
        BilingualText(
            fr="La validation de la provenance structurée ne vérifie pas toutes les "
            "affirmations en texte libre. Une revue par un analyste reste nécessaire.",
            en="Structured provenance validation does not verify every free-text claim. "
            "Analyst review remains necessary.",
        )
    ]

    def validate_active(active: ActiveIndex) -> None:
        limitations.extend(_index_limitations(active, corpus))

    retriever = DenseRetriever.from_active_index(
        active_path, embedder=embedder, validate_active=validate_active, index_root=index_root
    )
    return GroundedAnalysis(
        retriever=retriever,
        provider=provider,
        corpus=corpus,
        check_provenance=check_report_provenance,
        fits_embedding=retriever.fits_embedding,
        timeout_seconds=timeout_seconds,
        concurrency=concurrency,
        evidence_limitations=limitations,
        report_generation=report_generation,
    )
