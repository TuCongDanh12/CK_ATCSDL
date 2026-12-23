FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY masker.py proxy.py ./

EXPOSE 5433 8081

CMD ["python", "proxy.py"]
