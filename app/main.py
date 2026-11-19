from fastapi import FastAPI

app = FastAPI(
    title="SecureOps Release Lab",
    description="Security-focused DevSecOps and monitoring platform",
    version="0.1.0",
)

@app.get("/")
def home():
    return {
        "project": "SecureOps Release Lab",
        "status": "running"
    }

@app.get("/health")
def health_check():
    return {
        "status": "healthy",
        "service": "secureops-api"
    }

