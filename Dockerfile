# syntax=docker/dockerfile:1
# ONE PLACE FOR THE PYTHON VERSION. Both stages and the copied site-packages path
# below derive from this argument, because they have to agree: the build stage
# installs into the interpreter's own directory, and the runtime stage copies from
# exactly there. A separate literal in the COPY is what broke the build when
# Renovate raised the FROM lines to 3.15 and the path stayed at python3.13.
ARG PYTHON_VERSION=3.14

FROM python:${PYTHON_VERSION}-slim AS build
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
# uv for fast, reproducible installs
COPY --from=ghcr.io/astral-sh/uv:0.14 /uv /usr/local/bin/uv
COPY pyproject.toml README.md ./
COPY src ./src
RUN uv pip install --system --no-cache ".[redis,postgres]"
RUN rm -f /usr/local/bin/uv

FROM python:${PYTHON_VERSION}-slim AS runtime
# An ARG declared before the first FROM is outside every stage; naming it again
# brings it into this one. Without this line the path below expands to "python".
ARG PYTHON_VERSION
ENV PYTHONUNBUFFERED=1
# xmlsec1 binary (pysaml2 shells out to it); libxml2 runtime deps come with it
RUN apt-get update \
 && apt-get install -y --no-install-recommends xmlsec1 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /usr/local/lib/python${PYTHON_VERSION}/site-packages /usr/local/lib/python${PYTHON_VERSION}/site-packages
COPY --from=build /usr/local/bin /usr/local/bin
WORKDIR /app
# Smoke check baked in: import + xmlsec1 present
RUN python -c "import fastapi_auth.saml; import shutil; assert shutil.which('xmlsec1'), 'xmlsec1 missing'"
CMD ["python", "-c", "import fastapi_auth.saml as s; print('fastapi-auth-saml-federated', s.__version__)"]
