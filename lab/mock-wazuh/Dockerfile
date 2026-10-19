FROM python:3.12-slim
RUN pip install --no-cache-dir "fastapi>=0.115" "uvicorn>=0.30"
COPY app.py /app/app.py
WORKDIR /app
RUN useradd --uid 10002 mock
USER mock
EXPOSE 55000
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "55000"]
