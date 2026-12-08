# The throwaway browser for visit_page and expand_link. One container per visit, deleted
# afterwards. Built on Microsoft's official Playwright image (browsers included).
# Pinned to an exact fingerprint: a swapped image under the same name can't slip in.
# To update: new Playwright version here AND in the pip line below, then rebuild.
FROM mcr.microsoft.com/playwright/python:v1.65.3-noble@sha256:480ed4660a817474a498c4d4f8cd58871a6d4354e57aa048d8ed53c3f2cc17f6
RUN python3 -m pip install --no-cache-dir --break-system-packages playwright==1.65.3
COPY visit.py /app/visit.py
USER pwuser
WORKDIR /tmp
ENTRYPOINT ["python3", "/app/visit.py"]
