"""Chat engines: answer follow-up questions about one incident report.

The API only talks to the `ChatEngine` interface. Today we use `FakeChat`,
which builds answers from the report fields only. Later, a real LLM engine
will implement the same `answer()` method without changing the API.

Safety: the question is untrusted data. FakeChat only looks for a few
keywords to choose which report section to explain; it never executes,
repeats or obeys the question.
"""

import os

from .schemas import BilingualText, ChatResponse, ChatTurn, IncidentReport, Source

# Which report section a question is about, from simple FR/EN keywords.
# The first topic whose keyword appears in the question wins, so the more
# specific topics ("how do I check", "change the confidence") come first.
TOPIC_KEYWORDS = {
    "verify": [
        "how do i check",
        "how to check",
        "how can i check",
        "verify",
        "comment vérifier",
        "vérifier",
        "comment contrôler",
    ],
    "confidence": [
        "change the confidence",
        "affect the confidence",
        "more confident",
        "change la confiance",
        "affecte la confiance",
        "plus confiant",
    ],
    "missing": ["missing", "manque", "manquant", "lacune", "gap", "collect", "collecter"],
    "benign": ["benign", "bénin", "benin", "false positive", "faux positif", "legit", "légitime"],
    "recommendations": [
        "recommend",
        "recommand",
        "action",
        "faire",
        "should i",
        "respond",
        "réponse",
        "remédi",
        "remedi",
        "escalat",
        "escalad",
    ],
    "impact": ["impact", "risk", "risque", "consequence", "conséquence", "danger"],
    "hypotheses": [
        "why",
        "pourquoi",
        "mitre",
        "technique",
        "hypoth",
        "t1",
        "evidence",
        "preuve",
        "justif",
        "confidence",
        "confiance",
    ],
}


def detect_topic(question: str) -> str:
    """Return the report section a question is about ('summary' if unclear)."""
    text = question.lower()
    for topic, keywords in TOPIC_KEYWORDS.items():
        if any(keyword in text for keyword in keywords):
            return topic
    return "summary"


# Confidence levels in French sentences (the English answers use the raw level).
CONFIDENCE_FR = {"low": "faible", "medium": "moyenne", "high": "élevée"}


def _bilingual_bullets(items: list[BilingualText]) -> tuple[str, str]:
    """Bullet lists of bilingual items (contract v0.2): returns (fr, en)."""
    return (
        "\n".join(f"- {item.fr}" for item in items),
        "\n".join(f"- {item.en}" for item in items),
    )


class ChatEngine:
    """Interface every chat engine must follow."""

    def answer(
        self,
        report: IncidentReport,
        question: str,
        history: list[ChatTurn],
        language: str,
    ) -> ChatResponse:
        raise NotImplementedError


class FakeChat(ChatEngine):
    """Mock chat: picks a topic from keywords and explains that part of the report.

    The answer is built ONLY from report fields. `history` and `language`
    are accepted (the real engine will need them) but not used yet: both
    FR and EN are always filled.
    """

    def answer(
        self, report: IncidentReport, question: str, history: list[ChatTurn], language: str
    ) -> ChatResponse:
        topic = detect_topic(question)
        build = getattr(self, f"_answer_{topic}")
        fr, en = build(report)
        return ChatResponse(
            answer=BilingualText(fr=fr, en=en),
            sources=self._sources(report, topic),
            topic=topic,
        )

    # --- one method per topic: returns (fr, en) ---------------------------

    def _answer_hypotheses(self, report: IncidentReport) -> tuple[str, str]:
        if not report.hypotheses:
            return (
                "Le rapport ne propose aucune technique MITRE.",
                "The report does not propose any MITRE technique.",
            )
        fr_parts, en_parts = [], []
        for h in report.hypotheses:
            evidence = ", ".join(h.evidence) or "-"
            fr_parts.append(
                f"{h.mitre_id} ({h.mitre_name}), confiance "
                f"{CONFIDENCE_FR.get(h.confidence, h.confidence)}.\n"
                f"{h.justification.fr}\nPreuves observées : {evidence}."
            )
            en_parts.append(
                f"{h.mitre_id} ({h.mitre_name}), {h.confidence} confidence.\n"
                f"{h.justification.en}\nObserved evidence: {evidence}."
            )
        return ("\n\n".join(fr_parts), "\n\n".join(en_parts))

    def _answer_missing(self, report: IncidentReport) -> tuple[str, str]:
        if not report.missing_evidence:
            return (
                "Le rapport ne signale aucune preuve manquante.",
                "The report does not list any missing evidence.",
            )
        fr, en = _bilingual_bullets(report.missing_evidence)
        return (
            f"Pour confirmer ou écarter l'hypothèse, il manque :\n{fr}",
            f"To confirm or rule out the hypothesis, the following is missing:\n{en}",
        )

    def _answer_verify(self, report: IncidentReport) -> tuple[str, str]:
        if not report.missing_evidence:
            return (
                "Le rapport ne liste aucune vérification complémentaire.",
                "The report does not list any further check.",
            )
        fr, en = _bilingual_bullets(report.missing_evidence)
        return (
            "Pour vérifier, collectez chaque élément ci-dessous (journaux Sysmon, EDR, SIEM), "
            f"comparez-le à l'alerte et joignez-le au ticket :\n{fr}\n"
            "Aucune de ces étapes n'est exécutée automatiquement.",
            "To check, collect each item below (Sysmon, EDR, SIEM logs), compare it with the alert "
            f"and attach it to the ticket:\n{en}\n"
            "None of these steps is executed automatically.",
        )

    def _answer_confidence(self, report: IncidentReport) -> tuple[str, str]:
        if not report.hypotheses:
            return (
                "Le rapport ne propose aucune technique, donc aucune confiance à ajuster.",
                "The report proposes no technique, so there is no confidence to adjust.",
            )
        up = report.missing_evidence[0] if report.missing_evidence else None
        down = report.benign_alternatives[0] if report.benign_alternatives else None
        fr_parts, en_parts = [], []
        for h in report.hypotheses:
            fr = [
                f"Confiance actuelle pour {h.mitre_id} : "
                f"{CONFIDENCE_FR.get(h.confidence, h.confidence)}."
            ]
            en = [f"Current confidence for {h.mitre_id}: {h.confidence}."]
            if up:
                fr.append(
                    "Elle augmenterait si cet élément confirme une activité malveillante : "
                    f"{up.fr}."
                )
                en.append(f"It would go up if this item confirms malicious activity: {up.en}.")
            if down:
                fr.append(f"Elle baisserait si cette explication est confirmée : {down.fr}.")
                en.append(f"It would go down if this explanation is confirmed: {down.en}.")
            fr_parts.append("\n".join(fr))
            en_parts.append("\n".join(en))
        return ("\n\n".join(fr_parts), "\n\n".join(en_parts))

    def _answer_benign(self, report: IncidentReport) -> tuple[str, str]:
        if not report.benign_alternatives:
            return (
                "Le rapport ne propose aucune explication bénigne.",
                "The report does not propose any benign explanation.",
            )
        fr, en = _bilingual_bullets(report.benign_alternatives)
        return (
            f"Explications bénignes possibles à vérifier :\n{fr}",
            f"Possible benign explanations to check:\n{en}",
        )

    def _answer_recommendations(self, report: IncidentReport) -> tuple[str, str]:
        if not report.recommendations:
            return (
                "Le rapport ne contient aucune recommandation.",
                "The report does not contain any recommendation.",
            )
        fr = "\n".join(f"- [{r.priority}] {r.action.fr}" for r in report.recommendations)
        en = "\n".join(f"- [{r.priority}] {r.action.en}" for r in report.recommendations)
        return (
            "Actions suggérées (chacune doit être validée par un analyste, rien n'est exécuté "
            f"automatiquement) :\n{fr}",
            "Suggested actions (each one must be approved by an analyst, nothing is executed "
            f"automatically):\n{en}",
        )

    def _answer_impact(self, report: IncidentReport) -> tuple[str, str]:
        return (
            f"Impact potentiel : {report.potential_impact.fr}",
            f"Potential impact: {report.potential_impact.en}",
        )

    def _answer_summary(self, report: IncidentReport) -> tuple[str, str]:
        return (
            f"{report.summary.fr}\n\nVous pouvez demander : pourquoi cette technique MITRE, "
            "quelles preuves manquent, l'impact, les recommandations, "
            "ou les explications bénignes.",
            f"{report.summary.en}\n\nYou can ask: why this MITRE technique, what evidence is "
            "missing, "
            "the impact, the recommendations, or benign explanations.",
        )

    # --- sources ----------------------------------------------------------

    def _sources(self, report: IncidentReport, topic: str) -> list[Source]:
        """ATT&CK sources for questions about techniques, all sources otherwise."""
        if topic in ("hypotheses", "confidence"):
            return [s for s in report.sources if s.type == "attack"]
        return list(report.sources)


def get_chat_engine() -> ChatEngine:
    """Pick the chat engine from the PIPELINE environment variable (default: fake)."""
    name = os.getenv("PIPELINE", "fake").strip().lower()
    if name == "fake":
        return FakeChat()
    raise ValueError(f"Unknown PIPELINE value: {name!r} (only 'fake' is available)")
