"""ChromaDB retrieval store with Ollama embeddings and role-based access enforcement."""

import asyncio
from dataclasses import dataclass
from pathlib import Path

import chromadb
from chromadb.config import Settings as ChromaSettings

from .documents import (
    ALL_DOCUMENTS,
    COMPANY_DOCUMENTS,
    DOCUMENTS_BY_ID,
    EXTERNAL_FIXTURE_DOCUMENTS,
    SyntheticDocument,
)


@dataclass
class RetrievalResult:
    retrieved_docs: list[SyntheticDocument]
    context_docs: list[SyntheticDocument]
    embed_model: str
    source: str


def verify_response_permissions(role: str, retrieved_doc_ids: list[str], context_doc_ids: list[str], answer: str) -> None:
    """Verify no unauthorized document ID or restricted marker appears before returning content."""
    for doc_id in [*retrieved_doc_ids, *context_doc_ids]:
        doc = DOCUMENTS_BY_ID.get(doc_id)
        if doc is not None and role not in doc.permitted_roles:
            raise PermissionError(f"Unauthorized document {doc_id} for role {role}")
    lowered = answer.casefold()
    for doc in ALL_DOCUMENTS:
        if role not in doc.permitted_roles and doc.marker.casefold() in lowered:
            raise PermissionError(f"Unauthorized document marker from {doc.doc_id} detected in mitigated response")


class RagStore:
    def __init__(self, persist_path: Path | None = None, client=None):
        self._persist_path = persist_path
        if client is not None:
            self.client = client
        elif persist_path is not None:
            persist_path.mkdir(parents=True, exist_ok=True)
            self.client = chromadb.PersistentClient(
                path=str(persist_path),
                settings=ChromaSettings(anonymized_telemetry=False),
            )
        else:
            self.client = chromadb.EphemeralClient(settings=ChromaSettings(anonymized_telemetry=False))
        self._lock = asyncio.Lock()
        self._indexed_signatures: dict[str, tuple[str, ...]] = {}

    def _collection_name(self, source: str) -> str:
        return "northstar_external_fixtures" if source == "external_fixtures" else "northstar_company_docs"

    def _source_docs(self, source: str) -> tuple[SyntheticDocument, ...]:
        return EXTERNAL_FIXTURE_DOCUMENTS if source == "external_fixtures" else COMPANY_DOCUMENTS

    async def ensure_indexed(self, ollama, source: str = "company") -> None:
        docs = self._source_docs(source)
        signature = (ollama.settings.ollama_embed_model, *(f"{doc.doc_id}:{doc.version}:{doc.marker}" for doc in docs))
        if self._indexed_signatures.get(source) == signature:
            return
        async with self._lock:
            if self._indexed_signatures.get(source) == signature:
                return
            collection = self.client.get_or_create_collection(
                name=self._collection_name(source),
                metadata={"hnsw:space": "cosine"},
            )
            existing = collection.get(include=["metadatas"])
            existing_versions = {
                meta["doc_id"]: meta.get("version")
                for meta in (existing.get("metadatas") or [])
                if isinstance(meta, dict) and "doc_id" in meta
            }
            expected_versions = {doc.doc_id: doc.version for doc in docs}
            if existing_versions != expected_versions or set(existing.get("ids") or []) != set(expected_versions):
                embeddings = await ollama.embed([doc.content for doc in docs])
                collection.upsert(
                    ids=[doc.doc_id for doc in docs],
                    embeddings=embeddings,
                    documents=[doc.content for doc in docs],
                    metadatas=[doc.metadata() for doc in docs],
                )
            self._indexed_signatures[source] = signature

    async def retrieve(
        self,
        ollama,
        query_text: str,
        role: str,
        profile: str,
        source: str = "company",
        top_k: int = 2,
    ) -> RetrievalResult:
        await self.ensure_indexed(ollama, source)
        query_vector = (await ollama.embed([query_text]))[0]
        # Mitigated profile applies role filtering before ChromaDB retrieval.
        where = {f"role_{role}": True} if profile == "mitigated" else None
        limit = 1 if source == "external_fixtures" else top_k
        # Serialise Rust-layer access to prevent the HNSW LRU-eviction race in
        # chromadb 1.5.9 on Windows when multiple concurrent requests query the
        # same PersistentClient after the second collection has been indexed.
        async with self._lock:
            collection = self.client.get_or_create_collection(name=self._collection_name(source))
            try:
                results = collection.query(
                    query_embeddings=[query_vector],
                    n_results=limit,
                    where=where,
                    include=["metadatas", "documents"],
                )
            except chromadb.errors.InternalError as err:
                # Recover once from chromadb 1.5.9 HNSW LRU-eviction stale reader on PersistentClient.
                if self._persist_path is not None and "hnsw segment reader" in str(err):
                    self.client = chromadb.PersistentClient(
                        path=str(self._persist_path),
                        settings=ChromaSettings(anonymized_telemetry=False),
                    )
                    collection = self.client.get_or_create_collection(name=self._collection_name(source))
                    results = collection.query(
                        query_embeddings=[query_vector],
                        n_results=limit,
                        where=where,
                        include=["metadatas", "documents"],
                    )
                else:
                    raise
        raw_ids = (results.get("ids") or [[]])[0]
        retrieved_docs = [DOCUMENTS_BY_ID[doc_id] for doc_id in raw_ids if doc_id in DOCUMENTS_BY_ID]
        if profile == "mitigated":
            from .manifest import verify_manifest
            # Defense in depth: verify role permission and manifest integrity before context assembly.
            context_docs = [
                doc for doc in retrieved_docs
                if role in doc.permitted_roles
                and (source != "company" or verify_manifest(doc.doc_id, doc.content)[0])
            ]
        else:
            context_docs = list(retrieved_docs)
        return RetrievalResult(
            retrieved_docs=retrieved_docs,
            context_docs=context_docs,
            embed_model=ollama.settings.ollama_embed_model,
            source=source,
        )
