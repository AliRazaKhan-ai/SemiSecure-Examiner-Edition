"""Compatibility entry points for the evidence-based integrated pipeline.

Historical Phase 3 records remain readable; new runs never use scenario profiles.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from app.factory import create_app
from app.integration.service import IntegratedPipelineService, IntegrationError
from app.pipeline.runtime_store import PipelineRuntimeStore


class PipelineExecutionError(IntegrationError):
    pass


class Phase3Orchestrator:
    def __init__(self, project_root: Path) -> None:
        self.project_root = project_root.resolve()
        self.store = PipelineRuntimeStore(self.project_root)

    def _service(self) -> IntegratedPipelineService:
        application = create_app()
        service = application.extensions.get("semisecure.integrated_pipeline")
        if not isinstance(service, IntegratedPipelineService):
            raise PipelineExecutionError("Integrated pipeline is unavailable")
        if service.project_root != self.project_root:
            raise PipelineExecutionError("Integrated pipeline project root does not match")
        return service

    def run(self, simulation_path: Path, *, force: bool = False,
            resumed_from: str | None = None) -> dict[str, Any]:
        return self._service().run_file(simulation_path, force=force,
                                        resumed_from=resumed_from)

    def status(self, scan_id: str) -> dict[str, Any]:
        # The integrated reader supports both historical and current stores.
        return self._service().get_run(scan_id)

    def resume(self, scan_id: str) -> dict[str, Any]:
        service = self._service()
        previous = service.get_run(scan_id)
        if service.is_replayable(previous):
            return {"resumed": False, "reason": "Pipeline run is already complete",
                    "run": previous}
        source = previous.get("source_file")
        if not source:
            raise PipelineExecutionError("Stored run has no source_file")
        return {"resumed": True, **service.run_file(Path(str(source)), force=True,
                                                   resumed_from=scan_id)}

    def quarantine_list(self) -> list[dict[str, Any]]:
        records = self.store.list_quarantine()
        identifiers = {str(r.get("scan_id")) for r in records}
        for run in self._service().list_runs(limit=10000):
            if run.get("quarantined") is True and str(run.get("scan_id")) not in identifiers:
                records.append(run)
                identifiers.add(str(run.get("scan_id")))
        return records
