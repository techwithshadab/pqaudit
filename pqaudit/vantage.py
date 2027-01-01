"""Compare TLS probes of the same endpoints taken from different networks.

One probe sees one path. A hybrid ClientHello dropped from one network but answered from another
points at a box on the first path. Dropped the same way from every network points at the
endpoint, or at something in front of it that every path crosses. Run `pqaudit audit --host ...
--vantage NAME --format json` from each network, then compare the reports.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any

BLOCKED, NEGOTIATED = "blocked", "negotiated"


@dataclass(frozen=True)
class Observation:
    vantage: str
    status: str | None
    cause: str | None
    endings: tuple[str, ...]


@dataclass(frozen=True)
class EndpointComparison:
    endpoint: str
    observations: tuple[Observation, ...]
    reading: str
    verdict: str  # path | endpoint | consistent | inconclusive | single

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint,
            "verdict": self.verdict,
            "reading": self.reading,
            "observations": [
                {"vantage": o.vantage, "pq_status": o.status, "middlebox_cause": o.cause, "endings": list(o.endings)}
                for o in self.observations
            ],
        }


def _observations(report: dict[str, Any], label: str) -> dict[str, Observation]:
    vantage = (report.get("parameters") or {}).get("vantage") or label
    seen: dict[str, Observation] = {}
    for probe in report.get("tls_probes") or []:
        endpoint = f"{probe.get('host')}:{probe.get('port')}"
        endings = tuple(a.get("ending", "") for a in probe.get("probe_attempts") or [])
        seen[endpoint] = Observation(vantage, probe.get("pq_status"), probe.get("middlebox_cause"), endings)
    return seen


def _read(obs: tuple[Observation, ...]) -> tuple[str, str]:
    statuses = {o.status for o in obs}
    blocked = [o for o in obs if o.status == BLOCKED]
    if len(obs) < 2:
        return "single", "seen from one vantage point only; nothing to compare"
    if blocked and any(o.status == NEGOTIATED for o in obs):
        where = ", ".join(o.vantage for o in blocked)
        return "path", f"dropped only from {where} and negotiated elsewhere: a box on that path, not the endpoint"
    if len(blocked) == len(obs):
        causes = {o.cause for o in blocked}
        cause = f" ({causes.pop()})" if len(causes) == 1 else ""
        return "endpoint", (
            f"dropped from every vantage point{cause}: at the endpoint, or in front of it where every path crosses"
        )
    if len(statuses) == 1:
        return "consistent", f"the same from every vantage point: {next(iter(statuses))}"
    return "inconclusive", "the vantage points disagree in a way that points nowhere: " + ", ".join(
        f"{o.vantage}={o.status}" for o in obs
    )


def compare_vantage(reports: list[tuple[str, dict[str, Any]]]) -> list[EndpointComparison]:
    """Line up each endpoint's probes across (label, report) pairs."""
    per_report = [_observations(report, label) for label, report in reports]
    endpoints = sorted({e for seen in per_report for e in seen})
    rows: list[EndpointComparison] = []
    for endpoint in endpoints:
        obs = tuple(seen[endpoint] for seen in per_report if endpoint in seen)
        verdict, reading = _read(obs)
        rows.append(EndpointComparison(endpoint, obs, reading, verdict))
    return rows


def load_reports(paths: list[str]) -> list[tuple[str, dict[str, Any]]]:
    out = []
    for path in paths:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(data, dict) or "tls_probes" not in data:
            raise ValueError(f"{path} is not a pqaudit JSON audit report with TLS probes")
        out.append((Path(path).stem, data))
    return out


def render_vantage_text(rows: list[EndpointComparison]) -> str:
    if not rows:
        return "No TLS probes in these reports."
    lines = []
    for row in rows:
        lines.append(f"{row.endpoint}  [{row.verdict}]  {row.reading}")
        for o in row.observations:
            cause = f", cause {o.cause}" if o.cause else ""
            ended = f", ended: {', '.join(o.endings)}" if o.endings else ""
            lines.append(f"    {o.vantage}: {o.status or 'no verdict'}{cause}{ended}")
    return "\n".join(lines)


def render_vantage_json(rows: list[EndpointComparison]) -> str:
    return json.dumps({"endpoints": [r.to_dict() for r in rows]}, indent=2)
