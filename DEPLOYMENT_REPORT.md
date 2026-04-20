# Deployment Report: Stego-Secure-App

This section details the step-by-step process used to deploy the "Adaptive Pixel Steganography" system to a production environment.

---

## **Step 1: Local Environment & Dependency Setup**
Before cloud deployment, the environment is standardized to ensure all steganographic models (including DWT Haar) function correctly.

1.  **Clone the Repository:**
    ```bash
    git clone https://github.com/rkmaharana2004/stego-secure-app.git
    cd stego-secure-app
    ```
2.  **Configure Dependencies:** Versions are pinned to ensure compatibility with Python 3.10.
    **Snippet 1.1: requirements.txt**
    ```text
    fastapi==0.103.1
    numpy==1.26.4
    PyWavelets==1.4.1
    scikit-image==0.21.0
    ```
3.  **Restoration:** Explicitly added `PyWavelets` to fix the "0, 0" DWT result error.

---

## **Step 2: Containerization (Docker)**
To ensure the app runs identically on Render as it does locally, we use a Docker configuration.

1.  **Select Base Image:** `python:3.10-slim`.
2.  **Install System Libraries:** Add `libgomp1` for image processing.
    **Snippet 2.1: Dockerfile**
    ```dockerfile
    FROM python:3.10-slim
    WORKDIR /app
    RUN apt-get update && apt-get install -y libgomp1
    COPY requirements.txt .
    RUN pip install --no-cache-dir -r requirements.txt
    COPY . .
    CMD ["python", "app.py"]
    ```

---
**[Insert Image: Fig 7.1.1 - Build Logs showing successful package installation]**
---

## **Step 3: Memory Optimization (OOM Prevention)**
On Render's Free Tier (512MB RAM), processing multiple images causes crashes. We implemented a stepwise memory reclamation strategy.

1.  **Reduce Precision:** Cast image arrays to `float32` to cut RAM usage by 50%.
    **Snippet 3.1: evaluator.py**
    ```python
    diff = original.astype(np.float32) - stego.astype(np.float32)
    ```
2.  **Force Garbage Collection:** Manually delete arrays and trigger cleanup after every model run.
    **Snippet 3.2: app.py cleanup**
    ```python
    del stego_arr
    gc.collect() # Immediate memory release
    ```

---
**[Insert Image: Fig 7.2.1 - Metrics Dashboard showing stable RAM usage]**
---

## **Step 4: Render Cloud Deployment Configuration**
Follow these exact steps on the Render dashboard to go live:

1.  **Create Service:** Click "New +" -> "Web Service".
2.  **Connect Repo:** Select `rkmaharana2004/stego-secure-app`.
3.  **Enter Settings:**
    *   **Runtime:** Docker (Required)
    *   **Instance Type:** Free
4.  **Health Check Support:** Added a `HEAD` route to prevent the "503 Service Unavailable" boot loop.
    **Snippet 4.1: Root handling**
    ```python
    @app.get("/")
    @app.head("/") # Prevents Render health-check failure
    async def read_index():
        return FileResponse("index.html")
    ```

---
**[Insert Image: Fig 7.3.1 - Render Dashboard showing Service Live]**
---

## **Step 5: Verification & Usage**
Once the "Live" badge appears, the system is verified using the following steps:

1.  **Launch URL:** Open the provided `onrender.com` link.
2.  **Test Embedding:** Upload an image and verify the **Algorithm Leaderboard** populates with real data.
3.  **Check Decryption:** Enter the key to reveal the secret message.
4.  **Type Safety:** Ensure JSON results are cast to standard `float` to prevent 500 errors.

---
**[Insert Image: Fig 7.4.1 - Final App UI showing successful Leaderboard results]**
---

**Deployment Summary:**
*   **Platform:** Render (Docker)
*   **Stability:** Optimized for 512MB RAM
*   **Status:** Fully Operational
