# The sealed picture box (rule 4): the only place outside pictures are decoded.
# Run by src/scamcheck/images.py with no network, no files, the `nobody` user.
# Base pinned to an exact fingerprint; libraries pinned with a fingerprint for every file
# (requirements.txt, made from requirements.in with: uv pip compile --generate-hashes).
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
ENV PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r /app/requirements.txt
COPY worker.py /app/worker.py
USER 65534:65534
WORKDIR /tmp
ENTRYPOINT ["python3", "-I", "/app/worker.py"]
