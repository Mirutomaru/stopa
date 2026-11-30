"""STOPA — AI Orchestrátor (P0 Intelligence, I1).

Jednoduchý orchestrátor nad 5 agenty: explicitní volba nebo auto-routing podle
dotazu → sestavení promptu (system + user s CaseContext) → jeden LLM call →
validace JSON výstupu proti Pydantic modelu agenta (fail-closed).

``llm_call`` je injektovatelný callable ``(messages, max_tokens) -> str``,
tudíž celá orchestrace se testuje bez spuštěného LM Studio (offline).
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from pydantic import BaseModel, ValidationError

from stopa.intelligence.agents import AGENTS, DEFAULT_AGENT, AgentProfile
from stopa.intelligence.case_context import CaseContext
from stopa.intelligence.rag import RagContext


class OrchestrationError(Exception):
    """Chyba orchestrace (neznámý agent, nevalidní výstup LLM…)."""


#: citace [art:<id>] / [file:<id>] v odpovědi LLM
_CITATION_RE = re.compile(r"\[(?:art|file):([A-Za-z0-9_-]+)\]")

# auto-routing: klíčová slova → agent (řazení = priorita)
_ROUTE_KEYWORDS: list[tuple[str, tuple[str, ...]]] = [
    ("timeline_analyst", ("časová osa", "časovou osu", "timeline", "chronolog")),
    ("media_analyst", ("obrázek", "video", "audio", "exif", "manipulace", "multimedi")),
    ("artifact_analyst", ("artefakt", "artifact", "vysvětli", "explain")),
    ("report_analyst", ("report", "zpráva", "sestav podklady")),
]


def route_agent(question: str, agent_id: str | None = None) -> AgentProfile:
    """Vybere agenta.

    Explicitní ``agent_id`` má vždy přednost (neznámá → ``OrchestrationError``).
    Jinak auto-routing podle klíčových slov; default = case_analyst.
    """
    if agent_id is not None:
        prof = AGENTS.get(agent_id)
        if prof is None:
            raise OrchestrationError(f"neznámý agent: {agent_id}")
        return prof

    q = question.lower()
    for aid, keywords in _ROUTE_KEYWORDS:
        if any(kw in q for kw in keywords):
            return AGENTS[aid]
    return AGENTS[DEFAULT_AGENT]


def build_prompt(
    profile: AgentProfile,
    context: CaseContext,
    question: str,
    rag: RagContext | None = None,
    *,
    redact_pii: bool = True,
) -> list[dict[str, str]]:
    """Messages pro LLM: system (role agenta) + user (dotaz + kontext případu).

    ``rag`` — volitelný RAG retrieval (I2): vrstvy case/technical/knowledge se
    připojí jako izolovaný blok s citacemi; prázdný kontext = nic nepřidá.

    ``redact_pii`` — STP-019: před odesláním do LLM zmaskuje PII (telefony,
    e-maily, JID/handle) ve všech messages; default ON (viz STOPA_AI_GOVERNANCE).
    """
    user = (
        f"Dotaz: {question}\n\n"
        f"Dostupné vstupy tohoto agenta: {profile.inputs}.\n\n"
        "Data případu (read-only snapshot):\n"
        f"{context.to_prompt_block()}"
    )
    rag_block = rag.to_prompt_block() if rag is not None else ""
    if rag_block:
        user += "\n\n" + rag_block
    messages = [
        {"role": "system", "content": profile.system_prompt},
        {"role": "user", "content": user},
    ]
    if redact_pii:
        from stopa.domain.pii_redaction import redact_messages

        messages, _ = redact_messages(messages)
    return messages


def extract_citations(text: str) -> list[str]:
    """Unikátní citace [art:<id>]/[file:<id>] v pořadí výskytu."""
    seen: dict[str, None] = {}
    for m in _CITATION_RE.finditer(text):
        seen.setdefault(m.group(1), None)
    return list(seen)


#: E1-2 — citace s typovým prefixem (art = artefakt případu, file = zdrojový soubor).
_CITATION_KIND_RE = re.compile(r"\[(art|file):([A-Za-z0-9_-]+)\]")


def validate_agent_citations(
    text: str, *, artifact_ids: Iterable[str], source_ids: Iterable[str] = ()
) -> tuple[str, ...]:
    """E1-2 — fail-closed validace citací výstupu agenta.

    Vrací neznámé citace ve formátu ``[art:<id>]`` / ``[file:<id>]`` (pořadí
    výskytu):

    - ``[art:<id>]`` musí odkazovat na artefakt z ``artifact_ids``,
    - ``[file:<id>]`` na zdrojový soubor z ``source_ids``.

    Citace na neexistující záznam = halucinovaná opora — volající selže
    fail-closed a výstup se nepublikuje (nevýhodnější než „tichozelená“).
    """
    known_artifacts = set(artifact_ids)
    known_sources = set(source_ids)
    unknown: list[str] = []
    for kind, cid in _CITATION_KIND_RE.findall(text):
        pool = known_artifacts if kind == "art" else known_sources
        token = f"[{kind}:{cid}]"
        if cid not in pool and token not in unknown:
            unknown.append(token)
    return tuple(unknown)


def _rag_case_citations(rag: RagContext | None) -> tuple[set[str], set[str]]:
    """E1-2 — citace [art:<id>]/[file:<id>] z RAG case chunků.

    RAG retrieval může modelu předložit artefakty/soubory mimo omezený
    ``sample_artifacts`` snapshot; ty jsou pro něj platnou oporou, takže se
    započítávají do validační pooly (jiné vrstvy používají [tech:]/[know:]).
    """
    artifacts: set[str] = set()
    sources: set[str] = set()
    if rag is not None:
        for chunk in rag.case_chunks:
            for kind, cid in _CITATION_KIND_RE.findall(chunk.citation):
                (artifacts if kind == "art" else sources).add(cid)
    return artifacts, sources


def parse_output(profile: AgentProfile, raw_text: str) -> BaseModel:
    """Validuje JSON odpověď LLM proti výstupnímu modelu agenta (fail-closed).

    Zvládne markdown fence a proza kolem JSON objektu. Nevalidní →
    ``OrchestrationError`` s úryvkem odpovědi (auditovatelné).
    """
    text = raw_text.strip()
    # odstranění markdown fence ```json … ```
    if text.startswith("```"):
        text = re.sub(r"^```[a-zA-Z]*\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    # první { → poslední } (LLM občas přidá proza kolem)
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        raise OrchestrationError(
            f"agent {profile.id}: JSON objekt nenalezen v odpovědi: {raw_text[:200]!r}"
        )
    try:
        data = json.loads(text[start : end + 1])
    except json.JSONDecodeError as exc:
        raise OrchestrationError(f"agent {profile.id}: nevalidní JSON ({exc})") from exc
    try:
        return profile.output_model.model_validate(data)
    except ValidationError as exc:
        raise OrchestrationError(
            f"agent {profile.id}: výstup nesedí na model "
            f"{profile.output_model.__name__} ({exc.error_count()} chyb)"
        ) from exc


@dataclass(frozen=True)
class AgentResult:
    """Výsledek jednoho agentova úkolu (auditovatelný)."""

    agent_id: str
    output: BaseModel  # validovaný výstupní model agenta
    raw_text: str
    citations: list[str]
    prompt_chars: int
    duration_ms: float


def orchestrate(
    llm_call: Callable[[list[dict[str, str]], int], str],
    context: CaseContext,
    question: str,
    agent_id: str | None = None,
    rag: RagContext | None = None,
    *,
    redact_pii: bool = True,
) -> AgentResult:
    """Spustí jeden analytický úkol přes vybraného agenta.

    Args:
        llm_call: ``(messages, max_tokens) -> text odpovědi`` (IO vrstva).
        context: read-only snapshot případu.
        question: dotaz uživatele.
        agent_id: explicitní agent; ``None`` = auto-routing.
        rag: volitelný RAG retrieval (I2) — připojí se do promptu jako izolovaný blok.
        redact_pii: STP-019 — maskovat PII v promptu před LLM (default ON).

    Returns:
        ``AgentResult`` s validovaným výstupem a auditními metadaty.

    Raises:
        OrchestrationError: neznámý agent / nevalidní výstup LLM / neznámá
            citace (E1-2 fail-closed — halucinovaná opora se nepublikuje).
    """
    profile = route_agent(question, agent_id)
    messages = build_prompt(profile, context, question, rag=rag, redact_pii=redact_pii)
    prompt_chars = sum(len(m["content"]) for m in messages)

    t0 = time.monotonic()
    raw_text = llm_call(messages, profile.max_tokens)
    duration_ms = (time.monotonic() - t0) * 1000.0

    output = parse_output(profile, raw_text)

    # E1-2 — fail-closed validace citací výstupu: [art:<id>] musí odkazovat na
    # artefakt ze snapshotu (nebo z RAG case chunků mimo omezený snapshot),
    # [file:<id>] na zdroj případu. Neznámá opora = halucinovaná → výstup se
    # nepublikuje (OrchestrationError, ne „tichozelená“ odpověď).
    rag_artifacts, rag_sources = _rag_case_citations(rag)
    unknown = validate_agent_citations(
        raw_text,
        artifact_ids={str(a["id"]) for a in context.sample_artifacts if a.get("id")}
        | rag_artifacts,
        source_ids=set(context.source_ids) | rag_sources,
    )
    if unknown:
        raise OrchestrationError(
            f"agent {profile.id}: neznámá citace {unknown[0]} "
            "(halucinovaná opora — E1-2 fail-closed)"
        )

    return AgentResult(
        agent_id=profile.id,
        output=output,
        raw_text=raw_text,
        citations=extract_citations(raw_text),
        prompt_chars=prompt_chars,
        duration_ms=duration_ms,
    )
