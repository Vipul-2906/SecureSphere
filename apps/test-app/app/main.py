from fastapi import FastAPI

app = FastAPI(title="SecureSphere Test Application")


@app.get("/")
def root():
    return {"message": "SecureSphere test application"}


@app.get("/health")
def health():
    return {"status": "healthy"}