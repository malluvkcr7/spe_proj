FROM python:3.9-slim

# Install system dependencies for numpy/scikit
RUN apt-get update && apt-get install -y nginx build-essential && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# We wait for the model to be trained before starting defense
CMD ["python", "-u", "defense_ml.py"]