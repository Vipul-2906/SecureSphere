from fastapi import FastAPI

app = FastAPI(title="SecureSphere Policy Engine")


@app.get("/health")
def health():
    return {"status": "healthy"}