FROM python:3.12-slim
WORKDIR /frontend
COPY --from=ghcr.io/astral-sh/uv:0.9.17 /uv /uvx /bin/
COPY frontend/requirements.txt /frontend/requirements.txt
RUN uv pip install --system -r /frontend/requirements.txt
COPY frontend/app.py frontend/overview_ui.py frontend/import_ui.py frontend/knowledge_ui.py frontend/records_ui.py frontend/time_ui.py /frontend/
COPY frontend/style.css /frontend/style.css
COPY frontend/.streamlit /frontend/.streamlit
ENV PYTHONUNBUFFERED=1
EXPOSE 8501
CMD ["streamlit", "run", "app.py", "--server.address=0.0.0.0", "--server.port=8501", "--server.headless=true"]
