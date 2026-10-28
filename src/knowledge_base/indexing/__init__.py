"""Chunking, embedding, ChromaDB indexing, and retrieval checks for S2-11."""

from .build import BuildError, build_index, main
from .chunks import Chunk, ChunkingError, build_chunks, validate_chunks
from .embeddings import Embedder, EmbeddingError, MiniLmEmbedder
from .smoke import run_smoke_tests, validate_smoke_config
from .store import ChromaIndex, SearchHit, StoreError, VectorIndex

__all__ = [
    "BuildError",
    "ChromaIndex",
    "Chunk",
    "ChunkingError",
    "Embedder",
    "EmbeddingError",
    "MiniLmEmbedder",
    "SearchHit",
    "StoreError",
    "VectorIndex",
    "build_chunks",
    "build_index",
    "main",
    "run_smoke_tests",
    "validate_chunks",
    "validate_smoke_config",
]
