"""Render the handover diagnostic as Markdown and JSON."""
from __future__ import annotations

import json
from typing import Any

from .scenarios import Decision, ScenarioResult, fmt_time



def render_markdown(result: ScenarioResult) -> str:
    lines: list[str] = []
    lines.append("# Certbot ARI handover diagnostic")
    lines.append("")
    lines.append(
        "Fixed clock 2026-11-30T11:55:00Z. Fake CA is local and deterministic; "
        "no network calls are made. Rows are produced by calling the real "
        "`acme.client.ClientV2.renewal_time` through the real "
        "`certbot._internal.renewal.should_autorenew`.")
    lines.append("")
    lines.append(
        "Certificate ids are `vN@fingerprint-prefix`. `Newest archive cert` "
        "is what Certbot's renewal decision reads (`latest_common_version`); "
        "it is intentionally not the same as `/live` during a handover.")
    lines.append("")
    lines.append("## Timeline and checkpoints")
    lines.append("")
    lines.append("| Checkpoint (UTC) | Event | /live cert | Newest archive cert | ARI cache |")
    lines.append("|---|---|---|---|---|")
    for checkpoint in result.checkpoints:
        obs = checkpoint.observable
        cache = _cache_cell(obs.cache_cert_id, obs.cache_retry_after)
        lines.append(
            f"| {fmt_time(checkpoint.at)} | {checkpoint.label} | "
            f"{obs.live_cert_id} | {obs.decision_cert_id} | {cache} |")
    lines.append("")

    lines.append("## Renewal decisions")
    lines.append("")
    lines.append(
        "`ARI suggested` is the date returned by the CA for the consulted "
        "certificate. `Local fallback` is Certbot's own lifetime calculation "
        "for that same certificate, retained even when ARI wins. `Certbot "
        "uses` is the date the decision actually acts on.")
    lines.append("")
    lines.append(
        "| Check | /live cert | Consulted cert | CA request | ARI suggested | "
        "Local fallback | Certbot uses | Due? | Basis |")
    lines.append("|---|---|---|---|---|---|---|---|---|")
    for decision in result.decisions:
        consulted = decision.consulted_cert_id
        requested = _request_cell(decision)
        ari = _ari_cell(decision)
        lines.append(
            f"| {fmt_time(decision.at)}<br>{decision.label} | "
            f"{decision.live_cert_id} | {consulted} | {requested} | "
            f"{ari} | {_date_cell(decision.local_default_date)} | "
            f"{_date_cell(decision.effective_date)} | "
            f"{'yes' if decision.due else 'no'} | {decision.basis} |")
    lines.append("")

    lines.append("## Attribution of the two same-day suggestions")
    lines.append("")
    lines.append(
        "Both console suggestions fall on 2026-12-15 but belong to different "
        "certificates. The identity below is Certbot's ARI path component "
        "(`AKID.serial`), which is exactly what the URL selected.")
    lines.append("")
    lines.append("| Suggestion | Window (UTC) | ARI identity | Belongs to |")
    lines.append("|---|---|---|---|")
    for suggestion in result.suggestions:
        window = (f"{fmt_time(suggestion.start)} – "
                  f"{fmt_time(suggestion.end)}")
        lines.append(
            f"| {suggestion.note} | {window} | `{suggestion.cert_key}` | "
            f"{_suggestion_owner(result, suggestion.cert_key)} |")
    lines.append("")

    lines.append("## When local computation is used")
    lines.append("")
    lines.append(
        "- **No `renewalInfo` in the directory** — Certbot returns no ARI date "
        "and `should_autorenew` uses the local rule.")
    lines.append(
        "- **`ari_retry_after` is still in the future** — Certbot skips the CA "
        "call entirely. The stored value is only Retry-After; it does not "
        "retain the suggestedWindow, so no ARI date can be recovered and the "
        "local rule supplies the date. Certbot's own config also does not "
        "record which certificate populated that cache; the `owner` labels in "
        "the timeline are diagnostic-only sidecars.")
    lines.append(
        "- **The lineage has `renew_before_expiry`** — when ARI is absent or "
        "skipped, that interval supplies the date. An earlier ARI date still "
        "wins over a later interval; this is why the cert that once had "
        "`renew_before_expiry=1 day` showed 2026-12-01 locally while its ARI "
        "date was 2026-12-15.")
    lines.append(
        "- **No `renew_before_expiry`** — `_default_renewal_time` is the "
        "fallback. From `certbot/_internal/renewal.py`: if the lifetime is "
        "under 10 days, renew at the midpoint; otherwise at two-thirds of the "
        "lifetime. For the 90-day cert in this run that gives 2027-01-09, "
        "not the ARI date 2026-12-15.")
    lines.append("")

    lines.append("## Unconfirmed evidence")
    lines.append("")
    lines.append(
        "These statements could not be verified from the live symlink or the "
        "current archive alone. They are kept separate from the decisions "
        "table; no live identity is inferred from the archive cert.")
    lines.append("")
    if result.unconfirmed:
        for item in result.unconfirmed:
            lines.append(f"- {item}")
    else:
        lines.append("- None.")
    lines.append("")

    lines.append("## How to rerun")
    lines.append("")
    lines.append("```sh")
    lines.append(".venv/bin/python -m diagnostics.ari_handover --write")
    lines.append("```")
    lines.append("")
    return "\n".join(lines)


def render_json(result: ScenarioResult) -> str:
    payload: dict[str, Any] = {
        "generated_at": "fixed:2026-11-30T11:55:00Z",
        "checkpoints": [
            {
                "at": c.at.isoformat(),
                "label": c.label,
                "live_cert": c.observable.live_cert_id,
                "archive_cert": c.observable.decision_cert_id,
                "cache": {
                    "cert_id": c.observable.cache_cert_id,
                    "ari_retry_after": c.observable.cache_retry_after,
                },
            }
            for c in result.checkpoints
        ],
        "decisions": [
            {
                "at": d.at.isoformat(),
                "label": d.label,
                "live_cert": d.live_cert_id,
                "consulted_cert": d.consulted_cert_id,
                "ari_cert": d.ari_call.cert_id if d.ari_call else None,
                "ari_request_url": d.ari_call.requested_url if d.ari_call else None,
                "ari_date": d.ari_date,
                "local_date": d.local_default_date,
                "certbot_uses": d.effective_date,
                "due": d.due,
                "basis": d.basis,
                "same_date_source": d.basis_cert_id,
                "error": d.error,
            }
            for d in result.decisions
        ],
        "suggestions": [
            {
                "note": s.note,
                "start": s.start.isoformat(),
                "end": s.end.isoformat(),
                "ari_identity": s.cert_key,
            }
            for s in result.suggestions
        ],
        "unconfirmed": result.unconfirmed,
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def _suggestion_owner(result: ScenarioResult, cert_key: str) -> str:
    for decision in result.decisions:
        if decision.ari_call and decision.ari_call.cert_key == cert_key:
            return decision.consulted_cert_id
    return "not consulted live in this timeline"


def _cache_cell(cert_id: str, retry_after: str) -> str:
    if not retry_after:
        return "—"
    if cert_id:
        return f"{retry_after}<br>owner {cert_id}"
    return f"{retry_after}<br>owner unknown"


def _request_cell(decision: Decision) -> str:
    if decision.ari_call is None:
        if decision.cache_before.get("ari_retry_after"):
            return "skipped (cache)"
        return "not attempted"
    if decision.ari_call.error:
        return "failed"
    if decision.ari_call.requested_url:
        return "yes"
    return "none (no renewalInfo)"


def _ari_cell(decision: Decision) -> str:
    if decision.ari_call is None:
        if decision.cache_before.get("ari_retry_after"):
            return "not stored (cache)"
        return "—"
    if decision.ari_call.error:
        return "error"
    if decision.ari_call.suggested_time is None:
        return "none"
    return _date_cell(decision.ari_date)


def _date_cell(value: str | None) -> str:
    return value if value else "—"
