FROM python:3.12-slim
WORKDIR /app
COPY --from=ghcr.io/astral-sh/uv:0.9.17 /uv /uvx /bin/
COPY requirements.txt ./
RUN uv pip install --system -r requirements.txt
ARG RAG_INSTALL_DENSE=0
COPY requirements-dense.txt ./
RUN if [ "$RAG_INSTALL_DENSE" = "1" ]; then uv pip install --system 'torch==2.8.0+cpu' --index https://download.pytorch.org/whl/cpu && uv pip install --system -r requirements-dense.txt; fi
COPY app ./app
COPY knowledge ./knowledge
ENV PYTHONUNBUFFERED=1
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
