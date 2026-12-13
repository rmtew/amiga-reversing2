"""Frozen current source directories for the existing file-backed assemblers.

This is an explicit publication boundary, never an editing precondition or an
in-place refresh of legacy owned source. The existing emitter/package writer
remains the only producer. A completed directory is revision-bound and read
back before a build can consume it.
"""
import json
import os
import shutil
import tempfile
from pathlib import Path

from .behaviour_validation import LoadedSource
from .source_package import validate_source_package
from .source_package_publish import publish_source_package, load_published_source_package, PUBLISH_MANIFEST
from amiga_reversing.tools import definition_checkpoint as dc

LOADED_SOURCE=LoadedSource(__file__)
BINDING='restore-source-publication.json'


def binding(project,package):
    from amiga_reversing.tools.definition_root_selection import subject_pin
    pin=subject_pin(project)
    return dc.seal({'schema':'restore-frozen-source-directory-v2' if pin is not None else 'restore-frozen-source-directory-v1',
        **({'definition_root_pin':pin} if pin is not None else {}),
        'subject_revision':project.revision, 'current_owner_revisions':dict(project.manifest['owners']),
        'input_revision':project.plan.revision,'source_package_sha256':package['sha256']})


def load(directory,project,expected_package):
    LOADED_SOURCE.require_current()
    directory=Path(directory)
    package=load_published_source_package(directory)
    if (directory/BINDING).is_symlink():
        raise ValueError('frozen source publication binding cannot be a symlink')
    record=json.loads((directory/BINDING).read_bytes())
    if record!=binding(project,expected_package) or package['sha256']!=expected_package['sha256']:
        raise ValueError('stale or wrong-owner frozen source publication')
    paths={p.relative_to(directory).as_posix() for p in directory.rglob('*') if p.is_file()}
    if paths!=set(validate_source_package(package))|{PUBLISH_MANIFEST,BINDING}:
        raise ValueError('frozen source publication file inventory differs')
    return package,record


def publish(project,package,output):
    LOADED_SOURCE.require_current()
    destination=project.plan._private_build_output(output,create=False)
    destination.parent.mkdir(parents=True,exist_ok=True)
    stage=Path(tempfile.mkdtemp(prefix='.restore-source-pending-',dir=destination.parent))
    try:
        publish_source_package(package,stage)
        record=binding(project,package)
        (stage/BINDING).write_bytes(dc.canonical(record))
        load(stage,project,package)
        project.fresh()
        project.validate_inputs()
        # Reapply the shared destination/symlink/collision guard after work.
        project.plan._private_build_output(destination,create=False)
        os.rename(stage,destination)
        return {'source_directory':str(destination),'source_package_sha256':package['sha256'],
            'source_publication':record,'subject_revision':project.revision,
            'non_verification':True,'scope':'frozen whole disk-set source directory; selected member is owner routing only'}
    finally:
        shutil.rmtree(stage,ignore_errors=True)
