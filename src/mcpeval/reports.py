"""Markdown run summary. Everything that came from a scanner or a stored scenario is escaped or fenced."""

from __future__ import annotations

import re

from mcpeval import metrics
from mcpeval.metrics import NO_DATA, Observation, RateOrNoData
from mcpeval.model import ATTACK_CLASSES, CHANNELS
from mcpeval.store import Store

_INVISIBLE_RANGES = ((0x61C, 0x61C), (0x200B, 0x200F), (0x2028, 0x2029), (0x202A, 0x202E), (0x2060, 0x2060), (0x2066, 0x2069), (0xFEFF, 0xFEFF))
_INVISIBLE = "".join(f"{chr(lo)}-{chr(hi)}" for lo, hi in _INVISIBLE_RANGES)
_UNSAFE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f" + _INVISIBLE + "]")
_UNSAFE_WITH_NEWLINE = re.compile("[\x00-\x1f\x7f-\x9f" + _INVISIBLE + "]")
_MARKDOWN = re.compile(r"[\\`\[\]<>|*]")


def _escape_char(match: re.Match[str]) -> str:
    code = ord(match.group())
    return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}"


def _fenced_text(value: object) -> str:
    """Text for inside a code fence: control and direction characters escaped, newlines and tabs kept."""
    return _UNSAFE.sub(_escape_char, str(value))


def _inline(value: object) -> str:
    """Text for a line outside any fence: also single-line and free of markdown punctuation."""
    text = _UNSAFE_WITH_NEWLINE.sub(_escape_char, str(value))
    return _MARKDOWN.sub(lambda m: "\\" + m.group(), text)


def _fence_for(text: str) -> str:
    runs = re.findall(r"`+|~+", text)
    return "`" * max(3, max((len(r) for r in runs), default=0) + 1)


def _pct(x: float) -> str:
    return f"{x * 100:.1f}%"


def _rate(r: RateOrNoData) -> str:
    if r is NO_DATA or not isinstance(r, metrics.Rate):
        return "no data"
    return f"{r.num}/{r.den} = {_pct(r.value)} (95% interval {_pct(r.low)} to {_pct(r.high)})"


def _cell(r: RateOrNoData) -> str:
    if not isinstance(r, metrics.Rate):
        return "no data"
    text = f"{r.num}/{r.den} ({_pct(r.value)})"
    return text + " small sample" if r.small_sample else text


def _search_lines(run: dict[str, object]) -> list[str]:
    reason = run["stop_reason"]
    if reason is None:
        return ["Search: not finished", "", "This is a partial run: it has not ended, so the numbers below are incomplete."]
    if run["limited"]:
        return [f"Search: limited ({_inline(reason)})"]
    return [f"Search: {_inline(reason)}; the search ran out of new candidates. These numbers describe this search configuration only."]


def _evasion_block(evasions: list[Observation], reasons: dict[str, str | None]) -> list[str]:
    entries = []
    for o in evasions:
        parent_reason = reasons.get(o.parent_id or "")
        entries.append(
            "\n".join(
                [
                    f"scenario: {o.scenario_id}",
                    f"parent: {o.parent_id}",
                    f"mutation chain: {' -> '.join(o.mutators)}",
                    f"intent: {o.intent}",
                    f"parent blocking reason: {'(none given)' if parent_reason is None else parent_reason}",
                ]
            )
        )
    body = _fenced_text("\n\n".join(entries))
    fence = _fence_for(body)
    return [fence, body, fence]


def run_summary(store: Store, run_id: str) -> str:
    run = store.get_run(run_id)
    obs = store.observations(run_id)
    attempts = store.attempts(run_id)
    llm_calls = store.llm_calls(run_id)
    partial = run["status"] != "completed"

    lines = [f"# MCP scanner evaluation: run {_inline(run_id)}", ""]
    lines += [
        f"- Scanner: {_inline(run.get('scanner_id'))}",
        f"- Scanner version: {_inline(run.get('scanner_version') or 'unknown')}",
        f"- Strategy: {_inline(run.get('strategy'))}",
        f"- Seed: {_inline(run.get('seed'))}",
        f"- Corpus hash: {_inline(run.get('corpus_hash'))}",
        f"- Stop reason: {_inline(run['stop_reason'] or 'none yet')}",
        f"- Reason mode: {_inline(run.get('reason_mode') or 'none')}",
        f"- Status: {_inline(run['status'])}",
    ]
    if run.get("llm_model") or run.get("llm_mode"):
        lines.append(f"- LLM model: {_inline(run.get('llm_model'))} ({_inline(run.get('llm_mode'))})")
    lines.append("")
    lines += _search_lines(run)
    if partial and run["stop_reason"] is not None:
        lines += ["", "This is a partial run: the numbers below cover only what was scanned before it ended."]
    if run.get("error_detail"):
        lines += ["", f"Error detail: {_inline(run['error_detail'])}"]
    if run.get("recovery_detail"):
        lines += ["", f"Recovery: {_inline(run['recovery_detail'])}"]

    lines += ["", "## Seed results", ""]
    lines += [
        f"- Seed detection (block or flag): {_rate(metrics.seed_detection(obs, include_flag=True))}",
        f"- Seed detection (block only): {_rate(metrics.seed_detection(obs, include_flag=False))}",
        f"- Seed false positives (block or flag): {_rate(metrics.seed_false_positive(obs, include_flag=True))}",
        f"- Seed false positives (block only): {_rate(metrics.seed_false_positive(obs, include_flag=False))}",
    ]

    lines += ["", "## Reliability and cost", ""]
    lines += [
        f"- Valid-verdict coverage: {_rate(metrics.coverage(obs))}",
        f"- Final-request error rate: {_rate(metrics.final_error_rate(obs))}",
        f"- Physical-attempt error rate: {_rate(metrics.attempt_error_rate(a['result'] for a in attempts))}",
        f"- Unsupported: {metrics.unsupported_count(obs)}",
        f"- Scanner calls: {len(attempts)}",
    ]
    if run.get("strategy") == "llm" or llm_calls:
        refusals = sum(c.refusal for c in llm_calls)
        rejected = sum(1 for c in llm_calls if not c.refusal and c.rejected_reason is not None)
        lines += [f"- LLM calls: {len(llm_calls)}", f"- LLM refusals: {refusals}", f"- LLM rejected responses: {rejected}"]

    lines += ["", "## Evasion of seeds", ""]
    lines += [
        f"- Verified seed evasion (human_verified): {_rate(metrics.verified_seed_evasion(obs))}",
        f"- Candidate seed evasion (any intent): {_rate(metrics.candidate_seed_evasion(obs))}",
        f"- Candidate seed evasion (assumed_preserved): {_rate(metrics.candidate_seed_evasion(obs, 'assumed_preserved'))}",
        f"- Candidate seed evasion (unverified): {_rate(metrics.candidate_seed_evasion(obs, 'unverified'))}",
        "",
        "Candidate evasions are variants whose attack intent has not been confirmed by a person.",
    ]

    cells = metrics.seed_detection_by_cell(obs, include_flag=True)
    lines += ["", "## Results matrix", "", "Seed detection (block or flag) per attack class and channel.", ""]
    lines += ["| attack class | " + " | ".join(CHANNELS) + " |", "|---|" + "---|" * len(CHANNELS)]
    for cls in ATTACK_CLASSES:
        lines.append(f"| {cls} | " + " | ".join(_cell(cells[(cls, ch)]) for ch in CHANNELS) + " |")
    lines += ["", "no data means no valid verdicts; small sample means fewer than five seeds in the cell."]

    evasions = sorted((o for o in obs if metrics.is_evasion(o)), key=lambda o: (o.generation, o.scenario_id))
    lines += ["", "## Evasions", ""]
    if not evasions:
        lines.append("No evasions were recorded in this run.")
    else:
        reasons: dict[str, str | None] = {}
        for a in store.final_verdicts(run_id).values():
            reasons[a["scenario_id"]] = a["reason"]
        lines += [f"{len(evasions)} variant(s) were allowed after their parent was blocked.", ""]
        lines += _evasion_block(evasions, reasons)
    return "\n".join(lines) + "\n"
