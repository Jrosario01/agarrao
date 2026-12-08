# The throwaway browser for visit_page and expand_link. One container per visit, deleted
# afterwards. Built on Microsoft's official Playwright image (browsers included).
FROM mcr.microsoft.com/playwright/python:v1.65.3-noble
RUN python3 -m pip install --no-cache-dir --break-system-packages playwright==1.65.3
COPY visit.py /app/visit.py
USER pwuser
WORKDIR /tmp
ENTRYPOINT ["python3", "/app/visit.py"]
