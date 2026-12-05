FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /srv
RUN useradd --uid 10001 --create-home shield
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app
USER shield
EXPOSE 8188
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8188", "--workers", "1", "--no-access-log"]

