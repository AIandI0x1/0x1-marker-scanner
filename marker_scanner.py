"""Standalone scanner v0.1: offline, conservative work-signal classification."""
from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

_ALIAS_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\Z")
_URL_RE = re.compile(r"(?:https?://|www\.)\S+", re.IGNORECASE)


@dataclass(frozen=True)
class ScannerConfig:
    trusted_author_ids: frozenset[str]
    agent_aliases: Mapping[str, str]
    guardrail_aliases: frozenset[str] = frozenset({"stop", "hold", "cancel"})

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "ScannerConfig":
        authors = value.get("trusted_author_ids", [])
        aliases = value.get("agent_aliases", {})
        guardrails = value.get("guardrail_aliases", ["stop", "hold", "cancel"])
        if not isinstance(authors, list) or not all(isinstance(x, str) and x for x in authors):
            raise ValueError("trusted_author_ids must be an array of non-empty strings")
        if not isinstance(aliases, dict) or not all(
            isinstance(k, str) and isinstance(v, str) and k and v for k, v in aliases.items()
        ):
            raise ValueError("agent_aliases must map non-empty aliases to non-empty names")
        if not isinstance(guardrails, list) or not all(isinstance(x, str) and x for x in guardrails):
            raise ValueError("guardrail_aliases must be an array of non-empty strings")
        normalized = [x.casefold() for x in aliases]
        normalized_guardrails = [x.casefold() for x in guardrails]
        all_values = normalized + normalized_guardrails
        if any(not _ALIAS_RE.fullmatch(x) for x in [*aliases, *guardrails]):
            raise ValueError("aliases must match [A-Za-z0-9][A-Za-z0-9_.-]*")
        if len(set(all_values)) != len(all_values):
            raise ValueError("aliases must not collide after case-folding or overlap guardrails")
        return cls(frozenset(authors), {k.casefold(): v for k, v in aliases.items()},
                   frozenset(normalized_guardrails))


def _marker_pattern(aliases: Sequence[str]) -> re.Pattern[str] | None:
    if not aliases:
        return None
    alternatives = "|".join(re.escape(x) for x in sorted(aliases, key=len, reverse=True))
    # Reject word/dot continuations, plus any marker preceded by word/slash/!
    # so URLs, paths and repeated bang punctuation cannot manufacture markers.
    return re.compile(r"(?<![\w/!])!((?:" + alternatives + r"))(?![\w-]|\.[\w.])", re.IGNORECASE)


def _has_substantive_text(text: str, pattern: re.Pattern[str] | None) -> bool:
    remaining = _URL_RE.sub(" ", text)
    remaining = pattern.sub(" ", remaining) if pattern else remaining
    return re.search(r"[^\W\d_][\w'-]{1,}", remaining, flags=re.UNICODE) is not None


def classify(record: Mapping[str, Any], config: ScannerConfig) -> dict[str, Any]:
    """Classify a record only; caller supplies independently verified attribution."""
    author, text = record.get("author_id"), record.get("text")
    signed_agent = record.get("signed_agent")
    if not isinstance(author, str) or not author or not isinstance(text, str):
        return {"classification": "rejected", "reason": "missing_attribution_or_text",
                "work_signal": False, "action_authorized": False}
    if author not in config.trusted_author_ids:
        return {"classification": "rejected", "reason": "untrusted_author",
                "work_signal": False, "action_authorized": False}
    if not isinstance(signed_agent, bool):
        return {"classification": "rejected", "reason": "missing_or_invalid_signed_agent_flag",
                "work_signal": False, "action_authorized": False}
    if signed_agent:
        return {"classification": "rejected", "reason": "signed_agent_post",
                "work_signal": False, "action_authorized": False}

    pattern = _marker_pattern(tuple(config.agent_aliases) + tuple(config.guardrail_aliases))
    searchable_text = _URL_RE.sub(" ", text)
    found = pattern.findall(searchable_text) if pattern else []
    matched_aliases = [m.casefold() for m in found]
    if any(alias in config.guardrail_aliases for alias in matched_aliases):
        return {"classification": "guardrail", "reason": "guardrail_precedence",
                "work_signal": False, "action_authorized": False}

    # Use the same boundary-aware pattern for the leading marker as for all
    # detected markers, rather than a looser second regex.
    leading_alias = None
    leading_space = re.match(r"^\s*", text).end()
    if pattern:
        leading_match = pattern.match(text, leading_space)
        if leading_match:
            leading_alias = leading_match.group(1).casefold()
    if leading_alias in config.agent_aliases and _has_substantive_text(text, pattern):
        return {"classification": "addressed_work_signal", "agent": config.agent_aliases[leading_alias],
                "work_signal": True, "action_authorized": False}
    if any(alias in config.agent_aliases for alias in matched_aliases):
        return {"classification": "marker_seen_non_actionable", "work_signal": False,
                "action_authorized": False}
    return {"classification": "no_marker", "work_signal": False, "action_authorized": False}


def main() -> int:
    """CLI: JSON object on stdin; JSON classification on stdout."""
    try:
        payload = json.load(sys.stdin)
        if not isinstance(payload, dict) or not isinstance(payload.get("config"), dict) or not isinstance(payload.get("record"), dict):
            raise ValueError("input must contain object fields 'config' and 'record'")
        result = classify(payload["record"], ScannerConfig.from_mapping(payload["config"]))
    except (ValueError, json.JSONDecodeError) as exc:
        print(json.dumps({"classification": "rejected", "reason": "invalid_input", "detail": str(exc),
                          "work_signal": False, "action_authorized": False}, sort_keys=True))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
