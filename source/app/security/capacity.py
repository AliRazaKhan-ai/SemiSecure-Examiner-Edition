"""Fail-closed API mutation admission, shared with the managed CLI and monitor."""
import importlib.util
from pathlib import Path

from flask import g, jsonify, request

_path = Path(__file__).resolve().parents[2] / 'blockchain/ethereum/deployment/anvil_storage.py'
_spec = importlib.util.spec_from_file_location('api_anvil_storage', _path)
storage = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(storage)


def register_capacity_controls(app, project_root):
    root = Path(project_root)

    @app.before_request
    def admit_mutation():
        if request.method not in {'POST', 'PUT', 'PATCH', 'DELETE'} or request.url_rule is None:
            return None
        lease = storage.writer_lease(root)
        try:
            lease.__enter__()
        except (OSError, ValueError, KeyError, TypeError, RuntimeError):
            request.environ['semisecure.capacity_rejected'] = True
            response = jsonify({'ok': False, 'error': {
                'code': 'storage_capacity_unavailable',
                'message': 'New writes are temporarily blocked by storage safety checks.'},
                'correlation_id': getattr(g, 'correlation_id', None)})
            response.status_code = 503
            response.headers['Retry-After'] = '30'
            response.headers['Cache-Control'] = 'no-store'
            return response
        # Flask g belongs to the app context, which nested requests can share.
        # The WSGI environment belongs to this request only.
        request.environ['semisecure.capacity_lease'] = lease
        return None

    @app.teardown_request
    def release_mutation(_error):
        # Includes route execution and its response/audit processing, even on error.
        lease = request.environ.pop('semisecure.capacity_lease', None)
        request.environ.pop('semisecure.capacity_rejected', None)
        if lease is not None:
            lease.__exit__(None, None, None)
