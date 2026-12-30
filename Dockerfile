FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv/cloudmigrate-guard

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir --no-deps .

COPY .streamlit ./.streamlit
COPY app ./app
COPY data/sample ./data/sample

RUN useradd --create-home --uid 10001 guard
USER guard

EXPOSE 8501
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8501/_stcore/health', timeout=4)"]

# Inside the container the page must listen on every address. Publish the port only on
# your own computer: docker run --rm -p 127.0.0.1:8501:8501 cloudmigrate-guard
CMD ["streamlit", "run", "app/dashboard.py", "--server.address=0.0.0.0", "--server.headless=true"]

