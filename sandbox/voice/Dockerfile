# The sealed voice box (rule 4): the only place outside recordings are opened.
# Run by src/scamcheck/voice.py with no network, no files, the `nobody` user, on gVisor.
# Base pinned to an exact fingerprint (same as the picture box); libraries pinned with a
# fingerprint for every file (requirements.txt, made from requirements.in with:
#   uv pip compile requirements.in --generate-hashes --python-version 3.13 \
#     --python-platform x86_64-manylinux_2_28 --only-binary :all: -o requirements.txt).
# The Whisper model is downloaded at build time only, pinned by commit, every file checked
# against its fingerprint in models.txt. Build: docker build -t scamcheck-voice:1 sandbox/voice
# (add --build-arg MODEL=small for the smaller model).
FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
ENV PYTHONDONTWRITEBYTECODE=1 PIP_DISABLE_PIP_VERSION_CHECK=1
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r /app/requirements.txt
ARG MODEL=turbo
COPY models.txt fetch_model.py /app/build/
RUN python3 /app/build/fetch_model.py "$MODEL" /app/model && rm -rf /app/build && echo "$MODEL" > /app/model/NAME
COPY worker.py /app/worker.py
# Never try to download anything at run time (there's no network anyway).
ENV HF_HUB_OFFLINE=1 HF_HUB_DISABLE_TELEMETRY=1 OMP_NUM_THREADS=4
USER 65534:65534
WORKDIR /tmp
ENTRYPOINT ["python3", "-I", "/app/worker.py"]
