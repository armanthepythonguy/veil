FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir .[enterprise] && useradd -m -u 1000 veil
USER veil
EXPOSE 8788
HEALTHCHECK --interval=30s --timeout=3s --retries=3 CMD python -c "import httpx; httpx.get('http://127.0.0.1:8788/veil/health').raise_for_status()"
CMD ["python", "-m", "uvicorn", "veil.app:app", "--host", "0.0.0.0", "--port", "8788"]
