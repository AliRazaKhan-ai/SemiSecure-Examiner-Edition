"""Independent arithmetic and tamper checks; no training or artifact writes."""
import hashlib
import json

import numpy as np
import pytest

from scripts.ai.evaluate_models import binary_metrics, project_path, verify_inputs, serial_inference


def test_serial_scheduling_reaches_calibrated_forests_only_in_memory():
    from types import SimpleNamespace
    tree=SimpleNamespace(n_jobs=-1, fitted_threshold=.42)
    model=SimpleNamespace(n_jobs=None,calibrated_classifiers_=[SimpleNamespace(estimator=tree)])
    assert serial_inference(model) is model
    assert model.n_jobs==tree.n_jobs==1 and tree.fitted_threshold==.42


def test_binary_counts_and_rates_known_answer():
    m=binary_metrics([0,0,0,1,1,1],[0,0,1,0,1,1],[.1,.2,.8,.3,.7,.9])
    assert m['confusion_matrix']==[[2,1],[1,2]]
    for key in ('accuracy','precision','recall','f1'):assert m[key]==pytest.approx(2/3)
    assert m['false_positive_rate']==m['false_negative_rate']==pytest.approx(1/3)
    assert m['roc_auc']==pytest.approx(7/9)


def test_undefined_metrics_are_not_fabricated():
    m=binary_metrics([0,0],[0,0],[.1,.2])
    assert m['precision'] is None and m['recall'] is None and m['f1'] is None and m['roc_auc'] is None
    assert m['false_negative_rate'] is None and m['false_positive_rate']==0


@pytest.mark.parametrize('target,predicted,scores', [([],[],[]),([0],[0,1],[.2]),([2],[1],[.2]),([0],[2],[.2]),([0],[0],[float('nan')])])
def test_bad_metrics_rejected(target,predicted,scores):
    with pytest.raises(ValueError):binary_metrics(target,predicted,scores)


def test_lineage_tamper_rejected_before_model_loading(tmp_path):
    artifact=tmp_path/'model';artifact.write_bytes(b'not a model')
    good=hashlib.sha256(artifact.read_bytes()).hexdigest()
    payload={'dataset':{'path':'model','sha256':good},'normalizer':{'path':'model','sha256':good},
             'model_signals':{'path':'model','sha256':good},'split':{'path':'model','file_sha256':good},
             'models':{},'training':{'source_sha256':{}}}
    payload['lineage_digest']=hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
    manifest=tmp_path/'lineage.json';manifest.write_text(json.dumps(payload))
    assert verify_inputs(tmp_path,manifest)[1]=={'model':good}
    artifact.write_bytes(b'changed')
    with pytest.raises(ValueError,match='hash mismatch'):verify_inputs(tmp_path,manifest)


def test_outside_or_missing_input_refused(tmp_path):
    with pytest.raises(ValueError):project_path(tmp_path,'../outside')
    with pytest.raises(ValueError):project_path(tmp_path,'missing')
