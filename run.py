import os
import uvicorn
from pathlib import Path

if __name__ == "__main__":
    # Ensure directories exist
    BASE_DIR = Path(__file__).resolve().parent
    (BASE_DIR / "backend" / "uploads").mkdir(parents=True, exist_ok=True)
    (BASE_DIR / "backend" / "gallery").mkdir(parents=True, exist_ok=True)
    
    # Run the application
    uvicorn.run("backend.app:app", host="0.0.0.0", port=8000, reload=True)
