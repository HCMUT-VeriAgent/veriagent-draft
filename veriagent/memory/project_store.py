"""Cross-session incremental Project Findings Store backed by SQLite (ADR D6, D7, D11).

Schema (7 tables):
1. projects
2. files (path, sha256)
3. hypotheses
4. findings
5. evidence
6. tool_runs
7. hypothesis_evidence (N-to-N join table)
"""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

from veriagent.schemas import (
    AuditFinding,
    CodeLocation,
    Evidence,
    EvidenceType,
    HypothesisStatus,
    Impact,
    Likelihood,
    Severity,
    ToolRun,
    ToolRunStatus,
    VerificationLevel,
    VulnerabilityHypothesis,
    VulnerabilityType,
    new_audit_id,
    validate_hypothesis_transition,
)

DEFAULT_STORE_PATH = Path("memory") / "project_store.sqlite"
DEFAULT_EXCLUDE_DIRS = frozenset(
    {".git", "node_modules", "lib", "out", "cache", "artifacts", ".veriagent", "__pycache__"}
)

_SCHEMA_SQL = """
PRAGMA foreign_keys = ON;
PRAGMA journal_mode = WAL;

CREATE TABLE IF NOT EXISTS projects (
    project_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    root_path TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS files (
    project_id TEXT NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (project_id, path),
    FOREIGN KEY (project_id) REFERENCES projects(project_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS hypotheses (
    hypothesis_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    audit_id TEXT NOT NULL,
    vulnerability_type TEXT NOT NULL,
    standard_ids_json TEXT NOT NULL,
    target_file TEXT NOT NULL,
    target_contract TEXT,
    target_function TEXT,
    line_start INTEGER,
    line_end INTEGER,
    trigger_condition TEXT NOT NULL,
    status TEXT NOT NULL,
    verification_level TEXT,
    unverified_reason TEXT,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES projects(project_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    audit_id TEXT NOT NULL,
    hypothesis_id TEXT NOT NULL,
    title TEXT NOT NULL,
    vulnerability_type TEXT NOT NULL,
    standard_ids_json TEXT NOT NULL,
    impact TEXT NOT NULL,
    likelihood TEXT NOT NULL,
    severity TEXT NOT NULL,
    verification_level TEXT NOT NULL,
    status TEXT NOT NULL,
    location_json TEXT NOT NULL,
    description TEXT NOT NULL,
    recommendation TEXT NOT NULL,
    limitations_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES projects(project_id) ON DELETE CASCADE,
    FOREIGN KEY (hypothesis_id) REFERENCES hypotheses(hypothesis_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS evidence (
    evidence_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    audit_id TEXT NOT NULL,
    evidence_type TEXT NOT NULL,
    source_tool TEXT NOT NULL,
    run_id TEXT NOT NULL,
    location_json TEXT NOT NULL,
    content_json TEXT NOT NULL,
    resource_uri TEXT,
    sha256 TEXT,
    created_at TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES projects(project_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS tool_runs (
    run_id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL,
    audit_id TEXT NOT NULL,
    server TEXT NOT NULL,
    tool TEXT NOT NULL,
    full_tool_name TEXT NOT NULL,
    tool_version TEXT NOT NULL,
    args_hash TEXT NOT NULL,
    workspace_epoch INTEGER NOT NULL,
    hypothesis_id TEXT,
    target_location_json TEXT,
    status TEXT NOT NULL,
    summary TEXT NOT NULL,
    not_applicable_reason TEXT,
    resource_uri TEXT,
    sha256 TEXT,
    output_json TEXT,
    duration_ms INTEGER NOT NULL,
    timestamp TEXT NOT NULL,
    FOREIGN KEY (project_id) REFERENCES projects(project_id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS hypothesis_evidence (
    hypothesis_id TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    PRIMARY KEY (hypothesis_id, evidence_id),
    FOREIGN KEY (hypothesis_id) REFERENCES hypotheses(hypothesis_id) ON DELETE CASCADE,
    FOREIGN KEY (evidence_id) REFERENCES evidence(evidence_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_hypotheses_project_status
    ON hypotheses(project_id, status);
CREATE INDEX IF NOT EXISTS idx_hypotheses_project_file
    ON hypotheses(project_id, target_file);
CREATE INDEX IF NOT EXISTS idx_tool_runs_cache
    ON tool_runs(project_id, audit_id, full_tool_name, args_hash, workspace_epoch);
CREATE INDEX IF NOT EXISTS idx_tool_runs_hypothesis
    ON tool_runs(project_id, hypothesis_id);
"""


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _normalize_rel_path(path: str) -> str:
    return path.replace("\\", "/").lstrip("./")


def _hash_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class ProjectRecord(BaseModel):
    project_id: str
    name: str
    root_path: str
    created_at: str
    updated_at: str


class FileSyncReport(BaseModel):
    project_id: str
    added: list[str] = Field(default_factory=list)
    modified: list[str] = Field(default_factory=list)
    deleted: list[str] = Field(default_factory=list)
    unchanged: list[str] = Field(default_factory=list)
    affected_files: list[str] = Field(default_factory=list)
    stale_hypothesis_ids: list[str] = Field(default_factory=list)
    preserved_hypothesis_ids: list[str] = Field(default_factory=list)


class CachedToolCall(BaseModel):
    tool_run: ToolRun
    output_data: dict[str, Any] = Field(default_factory=dict)


class ProjectStore:
    """Persistent SQLite store for cross-session findings, file hashes, and epoch cache."""

    def __init__(self, db_path: Path | str = DEFAULT_STORE_PATH) -> None:
        self._db_path = Path(db_path).resolve()
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self._db_path))
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA_SQL)
        self._conn.commit()

    @property
    def db_path(self) -> Path:
        return self._db_path

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> ProjectStore:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def list_tables(self) -> list[str]:
        rows = self._conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' "
            "ORDER BY name"
        ).fetchall()
        return [str(r["name"]) for r in rows]

    # ------------------------------------------------------------------
    # Projects & incremental file hashing (ADR D6)
    # ------------------------------------------------------------------
    def get_or_create_project(
        self, root_path: Path | str, name: str | None = None
    ) -> ProjectRecord:
        norm_root = str(Path(root_path).resolve())
        row = self._conn.execute(
            "SELECT * FROM projects WHERE root_path = ?",
            (norm_root,),
        ).fetchone()
        now = _utc_now_iso()
        if row is not None:
            self._conn.execute(
                "UPDATE projects SET updated_at = ? WHERE project_id = ?",
                (now, row["project_id"]),
            )
            self._conn.commit()
            return ProjectRecord(
                project_id=str(row["project_id"]),
                name=str(row["name"]),
                root_path=str(row["root_path"]),
                created_at=str(row["created_at"]),
                updated_at=now,
            )

        from ulid import ULID

        project_id = f"PRJ-{ULID()}"
        proj_name = name or Path(norm_root).name
        self._conn.execute(
            "INSERT INTO projects (project_id, name, root_path, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (project_id, proj_name, norm_root, now, now),
        )
        self._conn.commit()
        return ProjectRecord(
            project_id=project_id,
            name=proj_name,
            root_path=norm_root,
            created_at=now,
            updated_at=now,
        )

    def _scan_sol_hashes(
        self,
        workspace_root: Path,
        exclude_dirs: set[str] | None = None,
    ) -> dict[str, str]:
        excluded = set(DEFAULT_EXCLUDE_DIRS)
        if exclude_dirs:
            excluded.update(exclude_dirs)

        hashes: dict[str, str] = {}
        root_resolved = workspace_root.resolve()
        if root_resolved.is_file() and root_resolved.suffix == ".sol":
            hashes[root_resolved.name] = _hash_file_sha256(root_resolved)
            return hashes

        for dirpath, dirnames, filenames in os.walk(root_resolved):
            dirnames[:] = sorted(d for d in dirnames if d not in excluded)
            base = Path(dirpath)
            for fname in sorted(filenames):
                if not fname.endswith(".sol"):
                    continue
                fpath = base / fname
                rel = _normalize_rel_path(fpath.relative_to(root_resolved).as_posix())
                if rel.startswith("test/veriagent_poc/"):
                    continue
                hashes[rel] = _hash_file_sha256(fpath)
        return hashes

    def get_file_hashes(self, project_id: str) -> dict[str, str]:
        rows = self._conn.execute(
            "SELECT path, sha256 FROM files WHERE project_id = ? ORDER BY path",
            (project_id,),
        ).fetchall()
        return {str(r["path"]): str(r["sha256"]) for r in rows}

    def sync_project_files(
        self,
        project_id: str,
        workspace_root: Path | str,
        *,
        dependency_graph: dict[str, Iterable[str]] | None = None,
        exclude_dirs: set[str] | None = None,
    ) -> FileSyncReport:
        """Re-hash all `.sol` files, mark affected hypotheses STALE, preserve unchanged ones."""
        current = self._scan_sol_hashes(Path(workspace_root), exclude_dirs=exclude_dirs)
        previous = self.get_file_hashes(project_id)

        added = sorted(p for p in current if p not in previous)
        deleted = sorted(p for p in previous if p not in current)
        modified = sorted(p for p in current if p in previous and current[p] != previous[p])
        unchanged = sorted(p for p in current if p in previous and current[p] == previous[p])

        # Expand directly changed/deleted files through optional call/import dependency graph
        affected: set[str] = set(modified) | set(deleted)
        if dependency_graph and affected:
            norm_graph = {
                _normalize_rel_path(k): {_normalize_rel_path(v) for v in vals}
                for k, vals in dependency_graph.items()
            }
            frontier = list(affected)
            while frontier:
                node = frontier.pop()
                for dep in norm_graph.get(node, ()):
                    if dep not in affected:
                        affected.add(dep)
                        frontier.append(dep)

        now = _utc_now_iso()
        stale_ids: list[str] = []
        preserved_ids: list[str] = []

        with self._conn:
            for path in deleted:
                self._conn.execute(
                    "DELETE FROM files WHERE project_id = ? AND path = ?",
                    (project_id, path),
                )
            for path, digest in current.items():
                self._conn.execute(
                    "INSERT INTO files (project_id, path, sha256, updated_at) "
                    "VALUES (?, ?, ?, ?) "
                    "ON CONFLICT(project_id, path) DO UPDATE SET "
                    "sha256 = excluded.sha256, updated_at = excluded.updated_at",
                    (project_id, path, digest, now),
                )

            hyp_rows = self._conn.execute(
                "SELECT hypothesis_id, target_file, status FROM hypotheses WHERE project_id = ?",
                (project_id,),
            ).fetchall()

            for row in hyp_rows:
                hyp_id = str(row["hypothesis_id"])
                target_file = _normalize_rel_path(str(row["target_file"]))
                cur_status = HypothesisStatus(str(row["status"]))

                if target_file in affected:
                    if cur_status != HypothesisStatus.STALE:
                        validate_hypothesis_transition(cur_status, HypothesisStatus.STALE)
                        self._conn.execute(
                            "UPDATE hypotheses SET status = ?, updated_at = ? "
                            "WHERE hypothesis_id = ?",
                            (HypothesisStatus.STALE.value, now, hyp_id),
                        )
                    stale_ids.append(hyp_id)
                else:
                    preserved_ids.append(hyp_id)

        return FileSyncReport(
            project_id=project_id,
            added=added,
            modified=modified,
            deleted=deleted,
            unchanged=unchanged,
            affected_files=sorted(affected),
            stale_hypothesis_ids=sorted(stale_ids),
            preserved_hypothesis_ids=sorted(preserved_ids),
        )

    # ------------------------------------------------------------------
    # Hypotheses, Evidence (N-to-N), Findings, ToolRuns (ADR D6, D11)
    # ------------------------------------------------------------------
    def save_hypothesis(
        self,
        project_id: str,
        audit_id: str,
        hypothesis: VulnerabilityHypothesis,
    ) -> VulnerabilityHypothesis:
        now = _utc_now_iso()
        loc = hypothesis.target_location
        norm_file = _normalize_rel_path(loc.file)

        existing = self._conn.execute(
            "SELECT status FROM hypotheses WHERE hypothesis_id = ?",
            (hypothesis.hypothesis_id,),
        ).fetchone()
        if existing is not None:
            validate_hypothesis_transition(
                HypothesisStatus(str(existing["status"])), hypothesis.status
            )

        with self._conn:
            self._conn.execute(
                """
                INSERT INTO hypotheses (
                    hypothesis_id, project_id, audit_id, vulnerability_type,
                    standard_ids_json, target_file, target_contract, target_function,
                    line_start, line_end, trigger_condition, status,
                    verification_level, unverified_reason, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(hypothesis_id) DO UPDATE SET
                    audit_id = excluded.audit_id,
                    vulnerability_type = excluded.vulnerability_type,
                    standard_ids_json = excluded.standard_ids_json,
                    target_file = excluded.target_file,
                    target_contract = excluded.target_contract,
                    target_function = excluded.target_function,
                    line_start = excluded.line_start,
                    line_end = excluded.line_end,
                    trigger_condition = excluded.trigger_condition,
                    status = excluded.status,
                    verification_level = excluded.verification_level,
                    unverified_reason = excluded.unverified_reason,
                    updated_at = excluded.updated_at
                """,
                (
                    hypothesis.hypothesis_id,
                    project_id,
                    audit_id,
                    hypothesis.vulnerability_type.value,
                    json.dumps(hypothesis.standard_ids),
                    norm_file,
                    loc.contract,
                    loc.function,
                    loc.line_start,
                    loc.line_end,
                    hypothesis.trigger_condition,
                    hypothesis.status.value,
                    hypothesis.verification_level.value if hypothesis.verification_level else None,
                    hypothesis.unverified_reason,
                    now,
                ),
            )
            for ev_id in hypothesis.evidence_ids:
                ev_exists = self._conn.execute(
                    "SELECT 1 FROM evidence WHERE evidence_id = ?", (ev_id,)
                ).fetchone()
                if ev_exists:
                    self._conn.execute(
                        "INSERT OR IGNORE INTO hypothesis_evidence (hypothesis_id, evidence_id) "
                        "VALUES (?, ?)",
                        (hypothesis.hypothesis_id, ev_id),
                    )
        return hypothesis

    def update_hypothesis_status(
        self,
        hypothesis_id: str,
        target_status: HypothesisStatus,
        *,
        verification_level: VerificationLevel | None = None,
        unverified_reason: str | None = None,
        clear_unverified_reason: bool = False,
        audit_id: str | None = None,
    ) -> VulnerabilityHypothesis:
        hyp = self.get_hypothesis(hypothesis_id)
        if hyp is None:
            raise KeyError(f"Unknown hypothesis_id: '{hypothesis_id}'")
        validate_hypothesis_transition(hyp.status, target_status)

        now = _utc_now_iso()
        new_level = (
            verification_level.value
            if verification_level is not None
            else (hyp.verification_level.value if hyp.verification_level else None)
        )
        if clear_unverified_reason:
            new_reason: str | None = None
        elif unverified_reason is not None:
            new_reason = unverified_reason
        else:
            new_reason = hyp.unverified_reason
        with self._conn:
            if audit_id is not None:
                self._conn.execute(
                    "UPDATE hypotheses SET status = ?, verification_level = ?, "
                    "unverified_reason = ?, audit_id = ?, updated_at = ? WHERE hypothesis_id = ?",
                    (target_status.value, new_level, new_reason, audit_id, now, hypothesis_id),
                )
            else:
                self._conn.execute(
                    "UPDATE hypotheses SET status = ?, verification_level = ?, "
                    "unverified_reason = ?, updated_at = ? WHERE hypothesis_id = ?",
                    (target_status.value, new_level, new_reason, now, hypothesis_id),
                )
        updated = self.get_hypothesis(hypothesis_id)
        assert updated is not None
        return updated

    def get_hypothesis_audit_id(self, hypothesis_id: str) -> str | None:
        row = self._conn.execute(
            "SELECT audit_id FROM hypotheses WHERE hypothesis_id = ?",
            (hypothesis_id,),
        ).fetchone()
        return str(row["audit_id"]) if row is not None else None

    def _row_to_hypothesis(self, row: sqlite3.Row) -> VulnerabilityHypothesis:
        ev_rows = self._conn.execute(
            "SELECT evidence_id FROM hypothesis_evidence WHERE hypothesis_id = ? "
            "ORDER BY evidence_id",
            (row["hypothesis_id"],),
        ).fetchall()
        return VulnerabilityHypothesis(
            hypothesis_id=str(row["hypothesis_id"]),
            vulnerability_type=VulnerabilityType(str(row["vulnerability_type"])),
            standard_ids=json.loads(str(row["standard_ids_json"])),
            target_location=CodeLocation(
                file=str(row["target_file"]),
                contract=row["target_contract"],
                function=row["target_function"],
                line_start=row["line_start"],
                line_end=row["line_end"],
            ),
            trigger_condition=str(row["trigger_condition"]),
            status=HypothesisStatus(str(row["status"])),
            evidence_ids=[str(r["evidence_id"]) for r in ev_rows],
            verification_level=(
                VerificationLevel(str(row["verification_level"]))
                if row["verification_level"]
                else None
            ),
            unverified_reason=row["unverified_reason"],
        )

    def get_hypothesis(self, hypothesis_id: str) -> VulnerabilityHypothesis | None:
        row = self._conn.execute(
            "SELECT * FROM hypotheses WHERE hypothesis_id = ?",
            (hypothesis_id,),
        ).fetchone()
        return self._row_to_hypothesis(row) if row is not None else None

    def list_hypotheses(
        self,
        project_id: str,
        *,
        statuses: set[HypothesisStatus] | None = None,
    ) -> list[VulnerabilityHypothesis]:
        if statuses:
            placeholders = ",".join("?" for _ in statuses)
            rows = self._conn.execute(
                f"SELECT * FROM hypotheses WHERE project_id = ? AND status IN ({placeholders}) "
                "ORDER BY hypothesis_id",
                (project_id, *(s.value for s in statuses)),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM hypotheses WHERE project_id = ? ORDER BY hypothesis_id",
                (project_id,),
            ).fetchall()
        return [self._row_to_hypothesis(r) for r in rows]

    def get_hypotheses_requiring_verification(
        self,
        project_id: str,
    ) -> list[VulnerabilityHypothesis]:
        """Return only OPEN or STALE hypotheses needing ICoverageGate verification (ADR D6)."""
        return self.list_hypotheses(
            project_id,
            statuses={HypothesisStatus.OPEN, HypothesisStatus.STALE},
        )

    def save_evidence(
        self,
        project_id: str,
        audit_id: str,
        evidence: Evidence,
        *,
        hypothesis_ids: Iterable[str] = (),
    ) -> Evidence:
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO evidence (
                    evidence_id, project_id, audit_id, evidence_type, source_tool,
                    run_id, location_json, content_json, resource_uri, sha256, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(evidence_id) DO UPDATE SET
                    content_json = excluded.content_json,
                    resource_uri = excluded.resource_uri,
                    sha256 = excluded.sha256
                """,
                (
                    evidence.evidence_id,
                    project_id,
                    audit_id,
                    evidence.evidence_type.value,
                    evidence.source_tool,
                    evidence.run_id,
                    evidence.location.model_dump_json(),
                    json.dumps(evidence.content, ensure_ascii=False),
                    evidence.resource_uri,
                    evidence.sha256,
                    evidence.created_at.isoformat(),
                ),
            )
            for hyp_id in hypothesis_ids:
                self._conn.execute(
                    "INSERT OR IGNORE INTO hypothesis_evidence (hypothesis_id, evidence_id) "
                    "VALUES (?, ?)",
                    (hyp_id, evidence.evidence_id),
                )
        return evidence

    def link_hypothesis_evidence(self, hypothesis_id: str, evidence_id: str) -> None:
        with self._conn:
            self._conn.execute(
                "INSERT OR IGNORE INTO hypothesis_evidence (hypothesis_id, evidence_id) "
                "VALUES (?, ?)",
                (hypothesis_id, evidence_id),
            )

    def list_evidence_for_hypothesis(
        self,
        hypothesis_id: str,
        *,
        audit_id: str | None = None,
    ) -> list[Evidence]:
        if audit_id is not None:
            rows = self._conn.execute(
                """
                SELECT e.* FROM evidence e
                JOIN hypothesis_evidence he ON he.evidence_id = e.evidence_id
                WHERE he.hypothesis_id = ? AND e.audit_id = ?
                ORDER BY e.evidence_id
                """,
                (hypothesis_id, audit_id),
            ).fetchall()
        else:
            rows = self._conn.execute(
                """
                SELECT e.* FROM evidence e
                JOIN hypothesis_evidence he ON he.evidence_id = e.evidence_id
                WHERE he.hypothesis_id = ?
                ORDER BY e.evidence_id
                """,
                (hypothesis_id,),
            ).fetchall()
        return [self._row_to_evidence(r) for r in rows]

    def _row_to_evidence(self, row: sqlite3.Row) -> Evidence:
        return Evidence(
            evidence_id=str(row["evidence_id"]),
            evidence_type=EvidenceType(str(row["evidence_type"])),
            source_tool=str(row["source_tool"]),
            run_id=str(row["run_id"]),
            location=CodeLocation.model_validate_json(str(row["location_json"])),
            content=json.loads(str(row["content_json"])),
            resource_uri=row["resource_uri"],
            sha256=row["sha256"],
            created_at=datetime.fromisoformat(str(row["created_at"])),
        )

    def save_finding(
        self,
        project_id: str,
        audit_id: str,
        finding: AuditFinding,
    ) -> AuditFinding:
        assert finding.severity is not None
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO findings (
                    finding_id, project_id, audit_id, hypothesis_id, title,
                    vulnerability_type, standard_ids_json, impact, likelihood,
                    severity, verification_level, status, location_json,
                    description, recommendation, limitations_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(finding_id) DO UPDATE SET
                    status = excluded.status,
                    verification_level = excluded.verification_level,
                    severity = excluded.severity,
                    description = excluded.description,
                    recommendation = excluded.recommendation,
                    limitations_json = excluded.limitations_json
                """,
                (
                    finding.finding_id,
                    project_id,
                    audit_id,
                    finding.hypothesis_id,
                    finding.title,
                    finding.vulnerability_type.value,
                    json.dumps(finding.standard_ids),
                    finding.impact.value,
                    finding.likelihood.value,
                    finding.severity.value,
                    finding.verification_level.value,
                    finding.status.value,
                    finding.location.model_dump_json(),
                    finding.description,
                    finding.recommendation,
                    json.dumps(finding.limitations),
                    _utc_now_iso(),
                ),
            )
            for ev_id in finding.evidence_ids:
                ev_exists = self._conn.execute(
                    "SELECT 1 FROM evidence WHERE evidence_id = ?", (ev_id,)
                ).fetchone()
                if ev_exists:
                    self._conn.execute(
                        "INSERT OR IGNORE INTO hypothesis_evidence (hypothesis_id, evidence_id) "
                        "VALUES (?, ?)",
                        (finding.hypothesis_id, ev_id),
                    )
        return finding

    def list_findings(self, project_id: str) -> list[AuditFinding]:
        rows = self._conn.execute(
            "SELECT * FROM findings WHERE project_id = ? ORDER BY finding_id",
            (project_id,),
        ).fetchall()
        results: list[AuditFinding] = []
        for row in rows:
            ev_rows = self._conn.execute(
                "SELECT evidence_id FROM hypothesis_evidence WHERE hypothesis_id = ? "
                "ORDER BY evidence_id",
                (row["hypothesis_id"],),
            ).fetchall()
            ev_ids = [str(r["evidence_id"]) for r in ev_rows]
            if not ev_ids:
                ev_ids = ["EV-LEGACY"]
            results.append(
                AuditFinding(
                    finding_id=str(row["finding_id"]),
                    hypothesis_id=str(row["hypothesis_id"]),
                    title=str(row["title"]),
                    vulnerability_type=VulnerabilityType(str(row["vulnerability_type"])),
                    standard_ids=json.loads(str(row["standard_ids_json"])),
                    impact=Impact(str(row["impact"])),
                    likelihood=Likelihood(str(row["likelihood"])),
                    severity=Severity(str(row["severity"])),
                    verification_level=VerificationLevel(str(row["verification_level"])),
                    status=HypothesisStatus(str(row["status"])),
                    location=CodeLocation.model_validate_json(str(row["location_json"])),
                    description=str(row["description"]),
                    evidence_ids=ev_ids,
                    recommendation=str(row["recommendation"]),
                    limitations=json.loads(str(row["limitations_json"])),
                )
            )
        return results

    def get_prior_findings_summary(self, project_id: str) -> list[dict[str, Any]]:
        """Compact summary of prior findings for prompt layer L5 (ADR D6)."""
        rows = self._conn.execute(
            """
            SELECT f.finding_id, f.hypothesis_id, f.title, f.vulnerability_type,
                   f.severity, f.verification_level, f.status AS finding_status,
                   h.status AS hypothesis_status, h.target_file, h.target_contract,
                   h.target_function
            FROM findings f
            JOIN hypotheses h ON h.hypothesis_id = f.hypothesis_id
            WHERE f.project_id = ?
            ORDER BY f.finding_id
            """,
            (project_id,),
        ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # ToolRuns, Epoch Cache & Stuck Detection (ADR D7, D11)
    # ------------------------------------------------------------------
    def save_tool_run(
        self,
        project_id: str,
        audit_id: str,
        tool_run: ToolRun,
        *,
        output_data: dict[str, Any] | None = None,
    ) -> ToolRun:
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO tool_runs (
                    run_id, project_id, audit_id, server, tool, full_tool_name,
                    tool_version, args_hash, workspace_epoch, hypothesis_id,
                    target_location_json, status, summary, not_applicable_reason,
                    resource_uri, sha256, output_json, duration_ms, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tool_run.run_id,
                    project_id,
                    audit_id,
                    tool_run.server,
                    tool_run.tool,
                    tool_run.full_tool_name,
                    tool_run.tool_version,
                    tool_run.args_hash,
                    tool_run.workspace_epoch,
                    tool_run.hypothesis_id,
                    (
                        tool_run.target_location.model_dump_json()
                        if tool_run.target_location
                        else None
                    ),
                    tool_run.status.value,
                    tool_run.summary,
                    tool_run.not_applicable_reason,
                    tool_run.resource_uri,
                    tool_run.sha256,
                    json.dumps(output_data, ensure_ascii=False)
                    if output_data is not None
                    else None,
                    tool_run.duration_ms,
                    tool_run.timestamp.isoformat(),
                ),
            )
        return tool_run

    def _row_to_tool_run(self, row: sqlite3.Row) -> ToolRun:
        return ToolRun(
            run_id=str(row["run_id"]),
            server=str(row["server"]),
            tool=str(row["tool"]),
            tool_version=str(row["tool_version"]),
            args_hash=str(row["args_hash"]),
            workspace_epoch=int(row["workspace_epoch"]),
            hypothesis_id=row["hypothesis_id"],
            target_location=(
                CodeLocation.model_validate_json(str(row["target_location_json"]))
                if row["target_location_json"]
                else None
            ),
            status=ToolRunStatus(str(row["status"])),
            summary=str(row["summary"]),
            not_applicable_reason=row["not_applicable_reason"],
            resource_uri=row["resource_uri"],
            sha256=row["sha256"],
            duration_ms=int(row["duration_ms"]),
            timestamp=datetime.fromisoformat(str(row["timestamp"])),
        )

    def list_tool_runs(
        self,
        project_id: str,
        *,
        audit_id: str | None = None,
        hypothesis_id: str | None = None,
    ) -> list[ToolRun]:
        clauses = ["project_id = ?"]
        params: list[Any] = [project_id]
        if audit_id is not None:
            clauses.append("audit_id = ?")
            params.append(audit_id)
        if hypothesis_id is not None:
            clauses.append("hypothesis_id = ?")
            params.append(hypothesis_id)
        sql = f"SELECT * FROM tool_runs WHERE {' AND '.join(clauses)} ORDER BY timestamp, run_id"
        rows = self._conn.execute(sql, params).fetchall()
        return [self._row_to_tool_run(r) for r in rows]

    def lookup_cache(
        self,
        project_id: str,
        audit_id: str,
        full_tool_name: str,
        args_hash: str,
        workspace_epoch: int,
    ) -> CachedToolCall | None:
        """Read-only cache lookup keyed by `(server.tool, args_hash, workspace_epoch)` (ADR D7)."""
        row = self._conn.execute(
            """
            SELECT * FROM tool_runs
            WHERE project_id = ? AND audit_id = ? AND full_tool_name = ?
              AND args_hash = ? AND workspace_epoch = ?
              AND status IN ('ok', 'not_applicable')
            ORDER BY timestamp DESC, run_id DESC
            LIMIT 1
            """,
            (project_id, audit_id, full_tool_name, args_hash, workspace_epoch),
        ).fetchone()
        if row is None:
            return None
        output_data = json.loads(str(row["output_json"])) if row["output_json"] else {}
        return CachedToolCall(tool_run=self._row_to_tool_run(row), output_data=output_data)

    def count_duplicate_calls(
        self,
        project_id: str,
        audit_id: str,
        full_tool_name: str,
        args_hash: str,
        workspace_epoch: int,
        *,
        hypothesis_id: str | None = None,
    ) -> int:
        """Count identical calls in the same workspace_epoch for stuck detection (>= 2, ADR D7)."""
        if hypothesis_id is not None:
            row = self._conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM tool_runs
                WHERE project_id = ? AND audit_id = ? AND full_tool_name = ?
                  AND args_hash = ? AND workspace_epoch = ? AND hypothesis_id = ?
                """,
                (project_id, audit_id, full_tool_name, args_hash, workspace_epoch, hypothesis_id),
            ).fetchone()
        else:
            row = self._conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM tool_runs
                WHERE project_id = ? AND audit_id = ? AND full_tool_name = ?
                  AND args_hash = ? AND workspace_epoch = ?
                """,
                (project_id, audit_id, full_tool_name, args_hash, workspace_epoch),
            ).fetchone()
        return int(row["cnt"]) if row is not None else 0

    # ------------------------------------------------------------------
    # Atomic per-session JSON snapshot (ADR D6)
    # ------------------------------------------------------------------
    def write_session_snapshot(
        self,
        project_id: str,
        audit_id: str | None,
        output_path: Path | str,
        *,
        extra_metadata: dict[str, Any] | None = None,
    ) -> Path:
        """Atomically persist a per-session JSON snapshot via temp-file + os.replace."""
        aid = audit_id or new_audit_id()
        target = Path(output_path).resolve()
        target.parent.mkdir(parents=True, exist_ok=True)

        proj_row = self._conn.execute(
            "SELECT * FROM projects WHERE project_id = ?", (project_id,)
        ).fetchone()
        if proj_row is None:
            raise KeyError(f"Unknown project_id: '{project_id}'")

        ev_rows = self._conn.execute(
            "SELECT * FROM evidence WHERE project_id = ? ORDER BY evidence_id",
            (project_id,),
        ).fetchall()
        link_rows = self._conn.execute(
            """
            SELECT he.hypothesis_id, he.evidence_id
            FROM hypothesis_evidence he
            JOIN hypotheses h ON h.hypothesis_id = he.hypothesis_id
            WHERE h.project_id = ?
            ORDER BY he.hypothesis_id, he.evidence_id
            """,
            (project_id,),
        ).fetchall()

        snapshot = {
            "snapshot_version": "1.0",
            "audit_id": aid,
            "generated_at": _utc_now_iso(),
            "project": dict(proj_row),
            "files": self.get_file_hashes(project_id),
            "hypotheses": [h.model_dump(mode="json") for h in self.list_hypotheses(project_id)],
            "findings": [f.model_dump(mode="json") for f in self.list_findings(project_id)],
            "evidence": [self._row_to_evidence(r).model_dump(mode="json") for r in ev_rows],
            "hypothesis_evidence": [dict(r) for r in link_rows],
            "tool_runs": [r.model_dump(mode="json") for r in self.list_tool_runs(project_id)],
            "metadata": extra_metadata or {},
        }

        encoded = json.dumps(snapshot, indent=2, ensure_ascii=False).encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(
            prefix=".snapshot_",
            suffix=".tmp",
            dir=str(target.parent),
        )
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(encoded)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_name, target)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise

        return target
