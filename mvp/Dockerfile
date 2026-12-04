FROM python:3.12-slim

WORKDIR /app

COPY apps/dashboard/requirements.txt ./dashboard-requirements.txt
COPY pyproject.toml ./
COPY src ./src
COPY apps/dashboard ./apps/dashboard
COPY .env.example applications.json ./

RUN pip install --upgrade pip \
    && pip install --no-cache-dir -r dashboard-requirements.txt \
    && pip install --no-cache-dir --no-deps -e .

EXPOSE 8080
CMD ["streamlit", "run", "apps/dashboard/app.py", "--server.port=8080", "--server.address=0.0.0.0"]
