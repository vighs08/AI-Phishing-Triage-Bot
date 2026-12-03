FROM python:3.13-slim

# Chromium prints the PDF report.
RUN apt-get update \
    && apt-get install -y --no-install-recommends chromium fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --create-home analyst
WORKDIR /app
COPY . .
RUN pip install --no-cache-dir -r requirements.txt && chown -R analyst:analyst /app
USER analyst

# Chromium's own sandbox cannot start in an unprivileged container. It only ever
# prints our own report page, which forbids scripts and network access.
ENV PYTHONUNBUFFERED=1 \
    INBOXVERDICT_BROWSER_ARGS="--no-sandbox --disable-dev-shm-usage"

EXPOSE 8501
CMD ["streamlit", "run", "app.py", "--server.address=0.0.0.0", "--server.headless=true"]
