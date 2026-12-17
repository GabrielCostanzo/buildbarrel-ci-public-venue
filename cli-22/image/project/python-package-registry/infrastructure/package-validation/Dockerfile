FROM ghcr.io/astral-sh/uv@sha256:5c3ab83183a73c5d319a77009eb425b60d5bb937f339fb7876788ebf567baf48 AS uv
FROM python@sha256:57cd7c3a7a273101a6485ba99423ee568157882804b1124b4dd04266317710de
COPY --from=uv /uv /usr/local/bin/uv
COPY project/python-package-registry/package/registry-cli/src/registry_cli/validation/sandbox.py /opt/buildbarrel/sandbox.py
COPY project/python-package-registry/package/registry-cli/src/registry_cli/validation/supervisor.py /opt/buildbarrel/supervisor.py
# Those two files are part of the registry client, so its licence goes with them.
COPY project/python-package-registry/package/registry-cli/LICENSE /opt/buildbarrel/LICENSE
# uv and the base image are other people's software under their own licences.
# The notices say which, and uv's two licence texts travel with its program.
COPY project/python-package-registry/infrastructure/package-validation/THIRD_PARTY_NOTICES /opt/buildbarrel/THIRD_PARTY_NOTICES
COPY project/python-package-registry/infrastructure/package-validation/licenses/ /opt/buildbarrel/licenses/
# Docker copies this directory's owner and mode into each fresh work volume.
RUN mkdir -p /work && chown 10001:10001 /work && chmod 0700 /work
USER 10001:10001
WORKDIR /work
ENV HOME=/work TMPDIR=/work/tmp UV_CACHE_DIR=/work/cache UV_PYTHON_DOWNLOADS=never UV_OFFLINE=1
