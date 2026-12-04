"""Shared PyBuilder tasks for the per-service projects."""
from pathlib import Path
from py_compile import compile as compile_file
from zipfile import ZipFile, ZIP_DEFLATED


def compile_service_files(project, logger):
    source = Path(project.basedir)
    output = Path(project.expand_path("$dir_target")) / "bytecode"
    output.mkdir(parents=True, exist_ok=True)
    for file in sorted(source.glob("*.py")):
        compile_file(str(file), str(output / (file.stem + ".pyc")), doraise=True)
        logger.info("Compiled %s", file.name)


def package_service_files(project, logger):
    source = Path(project.basedir)
    target = Path(project.expand_path("$dir_target"))
    artifact = target / f"{project.name}-{project.version}.zip"
    with ZipFile(artifact, "w", ZIP_DEFLATED) as archive:
        for file in sorted(source.glob("*.py")):
            if file.name != "build.py":
                archive.write(file, f"app/services/{source.name}/{file.name}")
        for file in sorted(source.glob("*.json")):
            archive.write(file, f"app/services/{source.name}/{file.name}")
        for name in ("README.md", "Makefile", "Dockerfile"):
            if (source / name).exists():
                archive.write(source / name, name)
    logger.info("Packaged %s", artifact)
