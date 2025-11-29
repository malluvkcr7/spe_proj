from fastapi import FastAPI, Request

app = FastAPI()

@app.get("/")
def read_root():
    return {"system": "AutoNet Target System", "status": "Online", "message": "Welcome, legitimate user."}

@app.get("/admin")
def read_admin():
    # In Phase 4, your Analyzer will catch people scanning this endpoint
    return {"alert": "SENSITIVE DATA", "data": "User DB, Passwords, Keys"}

@app.get("/health")
def health_check():
    return {"status": "healthy"}