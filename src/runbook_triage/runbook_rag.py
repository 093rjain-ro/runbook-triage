"""Markdown runbook chunker and pure-Python BM25 retriever."""

from __future__ import annotations

import math
import re
from collections import Counter
from pathlib import Path

from runbook_triage.models import AnomalyCluster, RetrievedChunk, RunbookChunk
from runbook_triage.security import safe_resolve_under_dir, sanitize_runbook_name

HEADING_RE = re.compile(r"^(#{1,3})\s+(?P<title>.+?)\s*$")
CODE_FENCE_RE = re.compile(r"^```(?:bash|sh|shell|zsh|sql|console)?\s*$", re.I)
TOKEN_RE = re.compile(r"[a-zA-Z0-9_.-]+")


def tokenize(text: str) -> list[str]:
    """Tokenize technical logs and markdown into lowercase searchable terms."""
    raw_tokens = TOKEN_RE.findall(text)
    expanded: list[str] = []
    for tok in raw_tokens:
        lower = tok.lower()
        expanded.append(lower)
        # Split dotted/dashed/underscored identifiers so partial matches also contribute
        for part in re.split(r"[._/-]+", lower):
            if len(part) >= 2 and part != lower:
                expanded.append(part)
    return expanded


def _extract_commands(lines: list[str]) -> list[str]:
    commands: list[str] = []
    in_code = False
    for line in lines:
        stripped = line.strip()
        if CODE_FENCE_RE.match(stripped) and not in_code:
            in_code = True
            continue
        if stripped.startswith("```") and in_code:
            in_code = False
            continue
        if in_code and stripped and not stripped.startswith("#"):
            commands.append(stripped)
    return commands


def chunk_markdown_runbook(document_name: str, markdown_text: str) -> list[RunbookChunk]:
    """Split a markdown runbook into heading-scoped chunks with exact line ranges."""
    lines = markdown_text.splitlines()
    chunks: list[RunbookChunk] = []

    current_section = "Overview"
    current_start = 1
    current_lines: list[str] = []

    def flush(end_line: int) -> None:
        nonlocal current_lines
        body = "\n".join(current_lines).strip()
        if body:
            chunk_id = f"{document_name}#{current_section}"
            chunks.append(
                RunbookChunk(
                    chunk_id=chunk_id,
                    document=document_name,
                    section=current_section,
                    line_start=current_start,
                    line_end=end_line,
                    content=body,
                    commands=_extract_commands(current_lines),
                )
            )
        current_lines = []

    for idx, line in enumerate(lines, start=1):
        heading = HEADING_RE.match(line)
        if heading and len(heading.group(1)) == 2:
            if current_lines:
                flush(idx - 1)
            current_section = heading.group("title").strip()
            current_start = idx
            current_lines = [line]
        else:
            if not current_lines and not line.strip():
                current_start = idx + 1
                continue
            current_lines.append(line)

    if current_lines:
        flush(len(lines))

    return chunks


def load_runbooks_from_dir(
    runbooks_dir: Path,
    custom_runbooks: dict[str, str] | None = None,
) -> list[RunbookChunk]:
    """Load markdown runbooks from disk plus optional request-scoped overrides."""
    documents: dict[str, str] = {}
    if runbooks_dir.exists():
        for path in sorted(runbooks_dir.glob("*.md")):
            resolved = safe_resolve_under_dir(runbooks_dir, path.name)
            documents[path.name] = resolved.read_text(encoding="utf-8")

    if custom_runbooks:
        for raw_name, content in custom_runbooks.items():
            safe_name = sanitize_runbook_name(raw_name)
            documents[safe_name] = content

    all_chunks: list[RunbookChunk] = []
    for doc_name, text in sorted(documents.items()):
        all_chunks.extend(chunk_markdown_runbook(doc_name, text))
    return all_chunks


class BM25Retriever:
    """Lightweight Okapi BM25 retriever over RunbookChunk sections."""

    def __init__(self, chunks: list[RunbookChunk], k1: float = 1.5, b: float = 0.75) -> None:
        self.chunks = chunks
        self.k1 = k1
        self.b = b
        self._doc_tokens: list[list[str]] = [tokenize(f"{c.document} {c.section} {c.content}") for c in chunks]
        self._doc_freqs: list[Counter[str]] = [Counter(tokens) for tokens in self._doc_tokens]
        self._doc_lens: list[int] = [len(tokens) for tokens in self._doc_tokens]
        self._avg_len: float = sum(self._doc_lens) / max(len(self._doc_lens), 1)

        df: Counter[str] = Counter()
        for freq in self._doc_freqs:
            for term in freq:
                df[term] += 1
        n_docs = len(chunks)
        self._idf: dict[str, float] = {
            term: math.log(1.0 + (n_docs - count + 0.5) / (count + 0.5))
            for term, count in df.items()
        }

    def search(self, query: str, top_k: int = 6) -> list[RetrievedChunk]:
        """Rank runbook chunks by BM25 relevance for the given query string."""
        if not self.chunks:
            return []
        q_tokens = tokenize(query)
        if not q_tokens:
            return []

        scored: list[RetrievedChunk] = []
        for idx, chunk in enumerate(self.chunks):
            freqs = self._doc_freqs[idx]
            doc_len = self._doc_lens[idx]
            score = 0.0
            for term in q_tokens:
                if term not in freqs:
                    continue
                tf = freqs[term]
                idf = self._idf.get(term, 0.0)
                denom = tf + self.k1 * (1.0 - self.b + self.b * (doc_len / max(self._avg_len, 1.0)))
                score += idf * ((tf * (self.k1 + 1.0)) / max(denom, 1e-9))
            if score > 0.0:
                scored.append(RetrievedChunk(chunk=chunk, score=round(score, 4)))

        scored.sort(key=lambda item: -item.score)
        return scored[:top_k]

    def retrieve_for_clusters(self, clusters: list[AnomalyCluster], top_k: int = 6) -> list[RetrievedChunk]:
        """Retrieve relevant runbook chunks using top anomaly templates, services, and excerpts."""
        if not clusters:
            return []
        query_parts: list[str] = []
        for cluster in clusters[:5]:
            query_parts.append(cluster.template)
            query_parts.extend(cluster.services)
            query_parts.append(cluster.sample_excerpt[:300])
        return self.search(" ".join(query_parts), top_k=top_k)
