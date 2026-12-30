"""Evaluate pinned existing artifacts on their recorded test split; never fit models.

This measures a two-design synthetic experiment and conditional AI fusion, not
real-silicon accuracy or the end-to-end hardware/compliance/deployment system.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import platform
import sys
from importlib.metadata import version
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import numpy as np
from sklearn.metrics import classification_report, confusion_matrix, roc_auc_score

from dataset import load_dataset, load_split, sha256_file
from lineage import load_lineage_manifest, framework_versions
from corpus_schema import require_matching_normalizer
from app.ai.feature_extraction.normalization import RobustNormalizer
from app.ai.pytorch_anomaly.loader import load_autoencoder
from app.ai.pytorch_anomaly.postprocessing import postprocess as ae_postprocess
from app.ai.risk_engine.model import load_risk_model
from app.ai.risk_engine.policy_fusion import fuse
from app.ai.tensorflow_classifier.loader import load_model
from app.ai.tensorflow_classifier.postprocessing import postprocess as cnn_postprocess


def project_path(root: Path, relative: str) -> Path:
    path = (root / relative).resolve()
    if not path.is_relative_to(root.resolve()) or not path.is_file():
        raise ValueError(f"missing or outside-project input: {relative}")
    return path


def verify_inputs(root: Path, lineage_path: Path):
    lineage = load_lineage_manifest(lineage_path)
    expected = {}
    for name in ('dataset', 'normalizer', 'model_signals'):
        item = lineage[name]; expected[item['path']] = item['sha256']
    expected[lineage['split']['path']] = lineage['split']['file_sha256']
    for item in lineage['models'].values():
        expected[item['artifact_path']] = item['artifact_sha256']
        expected[item['metrics_path']] = item['metrics_sha256']
    expected.update(lineage['training']['source_sha256'])
    for name, digest in expected.items():
        if sha256_file(project_path(root, name)) != digest:
            raise ValueError(f"lineage input hash mismatch: {name}")
    return lineage, expected


def binary_metrics(target, predicted, scores):
    target=np.asarray(target);predicted=np.asarray(predicted);scores=np.asarray(scores,dtype=float)
    if target.ndim!=1 or target.size==0 or target.shape!=predicted.shape or target.shape!=scores.shape:
        raise ValueError('metric arrays must be nonempty matching vectors')
    if not np.isin(target,[0,1]).all() or not np.isin(predicted,[0,1]).all() or not np.isfinite(scores).all():
        raise ValueError('invalid metric labels/scores')
    tn,fp,fn,tp=(int(v) for v in confusion_matrix(target,predicted,labels=[0,1]).ravel())
    ratio=lambda n,d: n/d if d else None
    return {'samples':len(target),'confusion_matrix':[[tn,fp],[fn,tp]],'matrix_order':['negative','positive'],
            'accuracy':(tn+tp)/len(target),'precision':ratio(tp,tp+fp),'recall':ratio(tp,tp+fn),
            'f1':ratio(2*tp,2*tp+fp+fn),'false_positive_rate':ratio(fp,fp+tn),'false_negative_rate':ratio(fn,fn+tp),
            'roc_auc':float(roc_auc_score(target,scores)) if len(np.unique(target))==2 else None,
            'undefined_metric_policy':'null for zero denominator or single-class AUC'}


def serial_inference(model):
    """Fix scheduling only, in memory; preserve every fitted parameter/artifact."""
    for estimator in [model]+[item.estimator for item in getattr(model,'calibrated_classifiers_',[])]:
        if hasattr(estimator,'n_jobs'):estimator.n_jobs=1
    return model


def evaluate(root: Path, lineage_path: Path, config_path: Path):
    lineage, hashes=verify_inputs(root,lineage_path)  # before deserializing any model
    config=json.loads(config_path.read_text())['ai']
    for name in ('tensorflow','pytorch','risk_engine'):
        if project_path(root,config[name]['model_path'])!=project_path(root,lineage['models'][name]['artifact_path']):
            raise ValueError(f'{name} configured model differs from lineage')
    if project_path(root,config['normalizer_path'])!=project_path(root,lineage['normalizer']['path']):
        raise ValueError('configured normalizer differs from lineage')
    if 'threshold' in config['pytorch'] or 'scale' in config['pytorch']:
        raise ValueError('evaluation requires recorded artifact calibration, not configuration overrides')
    dataset=project_path(root,lineage['dataset']['path'])
    manifest_path=dataset.with_suffix('.manifest.json')
    manifest=json.loads(manifest_path.read_text())
    if manifest['dataset_sha256']!=lineage['dataset']['sha256']:
        raise ValueError('corpus manifest dataset mismatch')
    features,sequences,labels=load_dataset(dataset)
    # Inspect original labels too: load_dataset's integer coercion must not hide fractional labels.
    with np.load(dataset,allow_pickle=False) as raw:
        original_labels=raw['labels']
        if original_labels.ndim!=1 or not np.array_equal(original_labels,labels):
            raise ValueError('labels must be integral and one-dimensional')
    if not np.isfinite(features).all() or not np.isfinite(sequences).all() or not np.isin(labels,[0,1,2]).all():
        raise ValueError('invalid corpus values')
    if list(config['tensorflow']['labels']) != manifest['class_labels'] or manifest['class_labels']!=['CLEAN','TROJAN','TAMPERED']:
        raise ValueError('class ordering mismatch')
    split=load_split(project_path(root,lineage['split']['path']),dataset,labels)
    if split.split_digest!=lineage['split']['split_digest']:
        raise ValueError('lineage split mismatch')
    indices=np.asarray(split.test_indices,dtype=int);y=labels[indices];binary=(y>0).astype(int)
    normalizer=RobustNormalizer.load(project_path(root,lineage['normalizer']['path']))
    names=require_matching_normalizer(normalizer.feature_names,dataset)
    x=normalizer.transform(features[indices]).astype(np.float32)
    import tensorflow as tf
    import torch
    tf.keras.utils.set_random_seed(42);torch.manual_seed(42);torch.set_num_threads(1)
    cnn_info=lineage['models']['tensorflow'];ae_info=lineage['models']['pytorch'];risk_info=lineage['models']['risk_engine']
    cnn=load_model(project_path(root,cnn_info['artifact_path']),cnn_info['artifact_sha256'])
    probabilities=np.asarray(cnn.predict(sequences[indices],batch_size=128,verbose=0),dtype=float)
    if probabilities.shape!=(len(indices),3) or not np.isfinite(probabilities).all() or np.any(probabilities<0) or not np.allclose(probabilities.sum(1),1,atol=1e-3):
        raise ValueError('invalid CNN probability output; refusing silent conversion')
    cnn_rows=[cnn_postprocess(row,tuple(config['tensorflow']['labels']),config['tensorflow']['min_confidence']) for row in probabilities]
    ae=load_autoencoder(project_path(root,ae_info['artifact_path']),len(names),config['pytorch'].get('latent_dim',8),ae_info['artifact_sha256'])
    if not np.isfinite([ae.threshold,ae.scale]).all():raise ValueError('nonfinite calibration')
    with torch.inference_mode():
        tensor=torch.as_tensor(x);errors=((ae.model(tensor)-tensor)**2).cpu().numpy()
    if not np.isfinite(errors).all():raise ValueError('nonfinite reconstruction error')
    ae_rows=[ae_postprocess(float(row.mean()),row,ae.threshold,ae.scale,names) for row in errors]
    signals=np.asarray([[c['score'],c['confidence'],a['score'],a['confidence']] for c,a in zip(cnn_rows,ae_rows)],dtype=np.float32)
    risk=serial_inference(load_risk_model(project_path(root,risk_info['artifact_path']),risk_info['artifact_sha256']))
    if list(risk.classes_)!=[0,1]:raise ValueError('risk class ordering mismatch')
    combined=np.column_stack([x,signals]).astype(np.float32)
    risk_prob=np.asarray(risk.predict_proba(combined),dtype=float)[:,1]
    if not np.isfinite(risk_prob).all() or np.any((risk_prob<0)|(risk_prob>1)):raise ValueError('invalid risk probabilities')
    controls={name:True for name in ('puf_authenticated','opentitan_verified','digital_twin_verified','hardware_ai_contract_complete')}
    fused=np.asarray([fuse(float(base),c['score'],a['score'],controls)[0] for base,c,a in zip(risk_prob,cnn_rows,ae_rows)])
    predicted=probabilities.argmax(1)
    metrics={
        'cnn_argmax':{'accuracy':float(np.mean(predicted==y)), 'confusion_matrix':confusion_matrix(y,predicted,labels=[0,1,2]).tolist(),
                      'class_order':manifest['class_labels'],'classification_report':classification_report(y,predicted,labels=[0,1,2],target_names=manifest['class_labels'],output_dict=True,zero_division=0),
                      'indeterminate_count':sum(c['label']=='INDETERMINATE' for c in cnn_rows),'min_confidence':config['tensorflow']['min_confidence']},
        'cnn_binary_argmax':binary_metrics(binary,predicted>0,1-probabilities[:,0]),
        'autoencoder':binary_metrics(binary,[a['label']=='ANOMALOUS' for a in ae_rows],[a['score'] for a in ae_rows]),
        'risk_classifier':binary_metrics(binary,risk.predict(combined),risk_prob),
        'conditional_fusion_block_at_0_65':binary_metrics(binary,fused>=.65,fused),
        'conditional_fusion_review_or_block_at_0_35':binary_metrics(binary,fused>=.35,fused),
    }
    control_results={}
    for missing in controls:
        scenario={k:v for k,v in controls.items() if k!=missing}
        scores=[fuse(float(b),c['score'],a['score'],scenario)[0] for b,c,a in zip(risk_prob,cnn_rows,ae_rows)]
        control_results[missing]={'samples':len(scores),'blocked':sum(v>=.65 for v in scores),'min_score':min(scores)}
    rows=[{'sample_index':int(i),'label':int(label),'cnn_probabilities':probabilities[j].tolist(),'cnn_label':cnn_rows[j]['label'],
           'reconstruction_error':ae_rows[j]['reconstruction_error'],'autoencoder_label':ae_rows[j]['label'],
           'risk_probability':float(risk_prob[j]),'fused_risk':float(fused[j]),
           'recommendation':'BLOCK' if fused[j]>=.65 else 'MANUAL_REVIEW' if fused[j]>=.35 else 'PROCEED_TO_COMPLIANCE'} for j,(i,label) in enumerate(zip(indices,y))]
    for folder in ('app/ai',):
        for p in sorted((root/folder).rglob('*.py')):hashes[p.relative_to(root).as_posix()]=sha256_file(p)
    for p in (lineage_path,config_path,manifest_path,Path(__file__)):
        hashes[p.relative_to(root).as_posix()]=sha256_file(p)
    return {'schema_version':'1.0','status':'EVALUATED_NOT_CERTIFIED','scope':'recorded synthetic held-out rows; conditional AI policy only',
            'lineage_digest':lineage['lineage_digest'],'input_and_source_sha256':hashes,
            'split':{'digest':split.split_digest,'seed':split.seed,'train':len(split.train_indices),'validation':len(split.validation_indices),'test':len(indices),'test_indices':indices.tolist()},
            'provenance':{'manifest':manifest_path.relative_to(root).as_posix(),'note':manifest['separability_note'],'independent_design_validation':'NOT_VERIFIED'},
            'thresholds':{'autoencoder':ae.threshold,'autoencoder_scale':ae.scale,'source':'MODEL_ARTIFACT; originally CLEAN_VALIDATION','risk_classifier':'model.predict; binary classes [0,1]','fusion_review':.35,'fusion_block':.65,'tuned_on_test':False},
            'assumed_controls':controls,'missing_control_checks':control_results,'metrics':metrics,'predictions':rows,
            'frameworks':framework_versions(),'inference_scheduling':'CPU; TensorFlow/PyTorch and risk forests single-threaded in isolated harness; no saved-model mutation',
            'limitations':['Two-design synthetic corpus; row split is not unseen-design generalization.',
                          'Training artifacts were not retrained. Self-hashed lineage is not independent provenance authentication.',
                          'Risk model used in-sample base-model signals during training; no out-of-fold stacking claim.',
                          'Hardware/compliance/ledger outcomes absent; passed controls here are explicit assumptions, not measured evidence.',
                          'No numeric acceptance threshold was supplied. Metrics are observations, not pass/fail certification.',
                          'Argmax metrics ignore abstention; indeterminate count is reported separately. Multiclass undefined precision/recall uses zero.']}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--lineage',type=Path,default=ROOT/'models/manifests/ai_training_lineage.json')
    parser.add_argument('--config',type=Path,default=ROOT/'configs/application/ai.json')
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.output.exists():parser.error('output already exists; choose a new evidence file')
    report=evaluate(ROOT,args.lineage.resolve(),args.config.resolve())
    args.output.parent.mkdir(parents=True,exist_ok=True)
    with args.output.open('x',encoding='utf-8') as stream:json.dump(report,stream,indent=2,allow_nan=False)
    print(json.dumps({'status':report['status'],'test_samples':report['split']['test'],'metrics':report['metrics']}))


if __name__=='__main__':main()
