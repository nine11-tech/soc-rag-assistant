"""Evidence-grounded prompt construction (S4-02); API integration follows in S4-07."""

from .report import (
    PROMPT_VERSION,
    SYSTEM_PROMPT,
    TriageGenerationOutput,
    TriagePromptPayload,
    build_report_prompt,
)

__all__: list[str] = [
    "PROMPT_VERSION",
    "SYSTEM_PROMPT",
    "TriageGenerationOutput",
    "TriagePromptPayload",
    "build_report_prompt",
]
