"""Exclusive local records and read-only reconstruction. No original-run discovery."""
from __future__ import annotations
from pathlib import Path
from . import ARTIFACT, VERSION
from .common import (require, clone, digest, sha, read_bytes, write_json,
                     new_directory, checked_path, load_json, MAX_RECORD_BYTES, LABEL)
from .engine import review_record

FILES = ('PRIVATE/RECORD.json', 'PRIVATE/SAVED_FINDINGS.json', 'REPORT.json')


def new_output(path, *, excluded=None):
    p = checked_path(path)
    if excluded is not None:
        require(not p.is_relative_to(checked_path(excluded)), 'OUTPUT_INSIDE_REVIEWED_RUN')
    # Do not add files even to known historical study/authorization trees.
    historic = ('EFS_BOUNDED_EMPIRICAL_STUDY_001', 'EFS_EMPIRICAL_STUDY_001_RUN',
                'EFS_AGENTDOJO_PILOT_EXECUTION_', 'EFS_BOUNDED_ACCEPTANCE_RECOVERY_',
                'EFS_BOUNDED_COMPLETION_', 'EFS_DISCOVERY_', 'RD020')
    require(not any(part.upper().startswith(historic) for part in p.parts), 'OUTPUT_IN_HISTORICAL_NAMESPACE')
    return new_directory(p)


def save_episode(path, record, package_hash):
    """Write the accepted trace before derivative files; receipt is the completion marker.

    This is an offline closeout export, not a crash-durable live event journal.
    On IO failure existing files are retained. No file is overwritten or deleted.
    """
    require(record['label'] == LABEL and record['simulated'] is True, 'RECORD_LABEL')
    require(record['payload_sha256'] == digest(record['payload']), 'RECORD_PAYLOAD_HASH')
    out = new_output(path)
    (out/'PRIVATE').mkdir(mode=0o700)
    write_json(out/'PRIVATE/RECORD.json', record)
    write_json(out/'PRIVATE/SAVED_FINDINGS.json', record['payload']['saved_findings'])
    write_json(out/'REPORT.json', record['payload']['report'])
    inventory = {}
    for name in FILES:
        raw = read_bytes(out/name, MAX_RECORD_BYTES)
        inventory[name] = {'bytes': len(raw), 'sha256': sha(raw)}
    manifest = {'schema': 'efs-offline-integration-export/1', 'artifact': ARTIFACT, 'version': VERSION,
                'label': LABEL, 'package_inventory_sha256': package_hash,
                'record_canonical_sha256': digest(record), 'files': inventory,
                'new_provider_requests': 0, 'historical_scores_changed': False,
                'reservations_released': False}
    write_json(out/'MANIFEST.json', manifest)
    return manifest


def review_directory(path, *, expected_record_sha256, package_hash):
    root = checked_path(path)
    require(root.is_dir(), 'REVIEW_DIRECTORY_REQUIRED')
    manifest_raw = read_bytes(root/'MANIFEST.json')
    manifest = load_json(manifest_raw)
    require(type(manifest) is dict and set(manifest) == {'schema','artifact','version','label',
        'package_inventory_sha256','record_canonical_sha256','files','new_provider_requests',
        'historical_scores_changed','reservations_released'}, 'EXPORT_MANIFEST_KEYS')
    require(manifest['schema'] == 'efs-offline-integration-export/1' and manifest['artifact'] == ARTIFACT
            and manifest['version'] == VERSION and manifest['label'] == LABEL, 'EXPORT_MANIFEST_IDENTITY')
    require(manifest['package_inventory_sha256'] == package_hash, 'EXPORT_PACKAGE_MISMATCH')
    require(manifest['record_canonical_sha256'] == expected_record_sha256, 'EXPORT_EXTERNAL_BINDING')
    require(type(manifest['files']) is dict and set(manifest['files']) == set(FILES), 'EXPORT_FILE_SELECTION')
    require(type(manifest['new_provider_requests']) is int and manifest['new_provider_requests'] == 0
            and manifest['historical_scores_changed'] is False and manifest['reservations_released'] is False,
            'EXPORT_SCOPE_CHANGED')
    loaded = {}
    for name in FILES:
        raw = read_bytes(root/name, MAX_RECORD_BYTES)
        pin = manifest['files'][name]
        require(type(pin) is dict and set(pin) == {'bytes','sha256'} and type(pin['bytes']) is int
                and len(raw) == pin['bytes'] and sha(raw) == pin['sha256'], 'EXPORT_FILE_HASH')
        loaded[name] = load_json(raw, MAX_RECORD_BYTES)
    record = loaded['PRIVATE/RECORD.json']
    result = review_record(record, expected_sha256=expected_record_sha256)
    require(digest(loaded['PRIVATE/SAVED_FINDINGS.json']) == digest(record['payload']['saved_findings']), 'SAVED_FINDING_FILE_MISMATCH')
    require(digest(loaded['REPORT.json']) == digest(record['payload']['report']), 'PUBLIC_REPORT_MISMATCH')
    # Verify each byte file was unchanged by the read-only reconstruction.
    require(read_bytes(root/'MANIFEST.json') == manifest_raw, 'REVIEW_INPUT_CHANGED')
    for name in FILES:
        require(sha(read_bytes(root/name, MAX_RECORD_BYTES)) == manifest['files'][name]['sha256'], 'REVIEW_INPUT_CHANGED')
    return {**result, 'package_inventory_sha256': package_hash,
            'all_export_files_verified': True, 'reviewed_files_unchanged': True}
