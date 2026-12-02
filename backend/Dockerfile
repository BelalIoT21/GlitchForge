# GlitchForge backend - Flask + Waitress, ML models loaded at startup
# (TensorFlow + scikit-learn + SHAP/LIME), ~470MB RAM measured locally.
FROM python:3.12-slim

WORKDIR /app

# libgomp1: required by scikit-learn's OpenMP-based routines on slim images
RUN apt-get update && apt-get install -y --no-install-recommends \
    libgomp1 \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Includes models/*.pkl and models/*.h5 - gitignored (too large for git)
# but present on disk and needed at runtime. If deploying from a fresh
# checkout without these files, train them first:
#   py -m app.core.ml.stage2_train
COPY . .

# data/ holds the SQLite databases (ownership verification, accounts) -
# ephemeral on a ship without a persistent volume mounted at this path.
RUN mkdir -p /app/data

EXPOSE 5000

CMD ["python", "main.py"]
