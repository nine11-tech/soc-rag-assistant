"""Local embedding model used by the Sprint 2 knowledge index.

The default is ChromaDB's bundled ONNX MiniLM encoder: no API key, no network
call at query time, and a tokenizer that we use to enforce the no-truncation
rule from docs/architecture/knowledge-index.md §3.3.
"""

from __future__ import annotations

from pathlib import Path
from typing import Protocol


class EmbeddingError(RuntimeError):
    """Raised when the embedding model cannot be loaded or used."""


class Embedder(Protocol):
    """Text-to-vector contract shared by the builder and retrieval."""

    model_id: str
    embedding_function: str
    dimension: int
    max_tokens: int
    normalized: bool

    def embed(self, texts: list[str]) -> list[list[float]]:
        """Return one vector per input text, in the same order."""

    def count_tokens(self, text: str) -> int:
        """Return the model-tokenizer length of ``text`` including special tokens."""


class MiniLmEmbedder:
    """``all-MiniLM-L6-v2`` via ChromaDB's bundled ONNX runtime."""

    model_id = "all-MiniLM-L6-v2"
    embedding_function = "chromadb.utils.embedding_functions.ONNXMiniLM_L6_V2"
    dimension = 384
    max_tokens = 256
    normalized = True

    def __init__(self) -> None:
        try:
            from chromadb.utils.embedding_functions import ONNXMiniLM_L6_V2
            from tokenizers import Tokenizer
        except ImportError as exc:  # pragma: no cover - covered by minimal installs
            raise EmbeddingError(
                "ChromaDB and tokenizers are required for MiniLM embeddings; "
                "install requirements.txt"
            ) from exc
        try:
            self._function = ONNXMiniLM_L6_V2()
            # This downloads and verifies the ONNX archive once, then loads it from cache.
            self._function(["warmup"])
            tokenizer_path = self._tokenizer_path()
            tokenizer = Tokenizer.from_file(str(tokenizer_path))
            # tokenizer.json enables 128-token truncation/padding; disable both so
            # count_tokens measures the full content before any split decision.
            tokenizer.no_truncation()
            tokenizer.no_padding()
            self._tokenizer = tokenizer
        except Exception as exc:
            raise EmbeddingError(f"Cannot load {self.model_id}: {exc}") from exc

    def _tokenizer_path(self) -> Path:
        download_path = getattr(self._function, "DOWNLOAD_PATH", None)
        folder = getattr(self._function, "EXTRACTED_FOLDER_NAME", None)
        if not download_path or not folder:
            raise EmbeddingError("ChromaDB ONNX embedding function has no model cache path")
        path = Path(download_path) / str(folder) / "tokenizer.json"
        if not path.is_file():
            raise EmbeddingError(f"MiniLM tokenizer not found at {path}")
        return path

    def embed(self, texts: list[str]) -> list[list[float]]:
        if not texts:
            return []
        try:
            vectors = self._function(texts)
        except Exception as exc:
            raise EmbeddingError(f"Embedding failed: {exc}") from exc
        result: list[list[float]] = []
        for vector in vectors:
            values = [float(value) for value in vector]
            if len(values) != self.dimension:
                raise EmbeddingError(
                    f"Expected {self.dimension} dimensions, got {len(values)}"
                )
            result.append(values)
        if len(result) != len(texts):
            raise EmbeddingError(
                f"Embedding count mismatch: {len(texts)} texts, {len(result)} vectors"
            )
        return result

    def count_tokens(self, text: str) -> int:
        try:
            return len(self._tokenizer.encode(text).ids)
        except Exception as exc:
            raise EmbeddingError(f"Tokenization failed: {exc}") from exc
