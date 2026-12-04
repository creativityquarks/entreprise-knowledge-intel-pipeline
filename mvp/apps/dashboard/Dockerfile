FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt pyproject.toml ./
COPY src ./src
COPY apps/dashboard ./apps/dashboard
COPY .env.example applications.json ./

RUN pip install --upgrade pip && pip install --no-cache-dir -e .

EXPOSE 8080
CMD ["streamlit", "run", "apps/dashboard/app.py", "--server.port=8080", "--server.address=0.0.0.0"]
