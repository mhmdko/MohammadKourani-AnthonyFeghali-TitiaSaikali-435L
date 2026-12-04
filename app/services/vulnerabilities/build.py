from pathlib import Path
import sys

from pybuilder.core import depends, init, task

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))
from tools.service_build import compile_service_files, package_service_files

name = "eece435l-vulnerabilities"
version = "2.0.0"
summary = "Vulnerabilities service for the Security Incident Response backend"
authors = ["Anthony Feghali"]
default_task = "package_service"

@init
def initialize(project):
    project.set_property("dir_target", "target")
    for dependency in ("Flask~=3.1", "Flask-SQLAlchemy~=3.1", "SQLAlchemy~=2.0.0", "PyJWT~=2.9", "python-dotenv~=1.0"):
        project.depends_on(dependency)

@task
def compile_service(project, logger):
    """Compile the service's Python modules."""
    compile_service_files(project, logger)

@task
@depends("compile_service")
def package_service(project, logger):
    """Package the service source and runtime configuration."""
    package_service_files(project, logger)
