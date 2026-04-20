import os
import io
import uuid
import hashlib
import hmac
import struct
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, Optional

from fastapi import FastAPI, UploadFile, File, Form, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response, FileResponse
from fastapi.staticfiles import StaticFiles
import numpy as np
from PIL import Image
from scipy.ndimage import convolve, sobel
from skimage.filters import threshold_otsu
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.hmac import HMAC
from cryptography.hazmat.backends import default_backend
import motor.motor_asyncio
from bson import ObjectId

from evaluator import StegoEvaluator
from ranking import AlgorithmRanker
from existing_models import MSBModel, DCTJStegModel, DWTHaarModel

# ---------- Configuration ----------
MONGODB_URI = os.getenv("MONGODB_URI", "mongodb://localhost:27017")
DB_NAME = "stego_db"
MAX_FILE_SIZE_MB = 16
TTL_HOURS = 24
MAGIC = 0x53544547
HEADER_SIZE = 84  # 4+4+12+32+32

# Directories for local fallback
BASE_DIR = Path(__file__).resolve().parent
UPLOAD_DIR = BASE_DIR / "uploads"
GALLERY_DIR = BASE_DIR / "gallery"
UPLOAD_DIR.mkdir(exist_ok=True)
GALLERY_DIR.mkdir(exist_ok=True)

# ---------- FastAPI App ----------
app = FastAPI(title="KRISHNA Steganography System")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount static files
app.mount("/uploads", StaticFiles(directory=str(UPLOAD_DIR)), name="uploads")
app.mount("/gallery", StaticFiles(directory=str(GALLERY_DIR)), name="gallery")

# ---------- MongoDB Setup ----------
client = None
db = None
fs = None

async def init_db():
    global client, db, fs
    try:
        client = motor.motor_asyncio.AsyncIOMotorClient(MONGODB_URI, serverSelectionTimeoutMS=2000)
        await client.admin.command('ping')
        db = client[DB_NAME]
        from motor.motor_asyncio import AsyncIOMotorGridFSBucket
        fs = AsyncIOMotorGridFSBucket(db)
        await db["fs.files"].create_index([("uploadDate", 1)], expireAfterSeconds=TTL_HOURS * 3600)
        print("Connected to MongoDB successfully.")
    except Exception as e:
        print(f"MongoDB connection failed: {e}. Falling back to local storage.")
        client = None
        db = None
        fs = None

@app.on_event("startup")
async def startup_event():
    await init_db()

# ---------- In‑Memory Task Store ----------
tasks: Dict[str, Dict[str, Any]] = {}

# ---------- Crypto Helpers ----------
def derive_key(password: str) -> bytes:
    return hashlib.sha256(password.encode()).digest()

def aes_gcm_encrypt(plaintext: bytes, key: bytes) -> tuple[bytes, bytes, bytes]:
    nonce = os.urandom(12)
    cipher = Cipher(algorithms.AES(key), modes.GCM(nonce), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(plaintext) + encryptor.finalize()
    return nonce, ciphertext, encryptor.tag

def aes_gcm_decrypt(nonce: bytes, ciphertext: bytes, tag: bytes, key: bytes) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.GCM(nonce, tag), backend=default_backend())
    decryptor = cipher.decryptor()
    return decryptor.update(ciphertext) + decryptor.finalize()

def build_header(ciphertext: bytes, nonce: bytes, tag: bytes, key: bytes) -> bytes:
    payload = ciphertext + tag
    magic = struct.pack(">I", MAGIC)
    length = struct.pack(">I", len(payload))
    hash_val = hashlib.sha256(payload).digest()
    h = HMAC(key, hashes.SHA256(), backend=default_backend())
    h.update(payload + hash_val)
    mac = h.finalize()
    return magic + length + nonce + hash_val + mac

def verify_and_decrypt(data: bytes, key: bytes) -> bytes:
    if len(data) < HEADER_SIZE:
        raise ValueError("Data too short for header.")
    header = data[:HEADER_SIZE]
    payload = data[HEADER_SIZE:]
    magic, length = struct.unpack(">II", header[:8])
    if magic != MAGIC or length != len(payload):
        raise ValueError("Invalid header magic or length.")
    nonce = header[8:20]
    stored_hash = header[20:52]
    stored_mac = header[52:84]
    computed_hash = hashlib.sha256(payload).digest()
    if not hmac.compare_digest(stored_hash, computed_hash):
        raise ValueError("Payload hash mismatch.")
    h = HMAC(key, hashes.SHA256(), backend=default_backend())
    h.update(payload + computed_hash)
    h.verify(stored_mac)
    ciphertext = payload[:-16]
    tag = payload[-16:]
    return aes_gcm_decrypt(nonce, ciphertext, tag, key)

# ---------- Otsu‑Sobel Edge Detection ----------
def detect_edges_otsu_sobel(img: np.ndarray) -> np.ndarray:
    green = img[:, :, 1].astype(np.float32) & 0xFE
    blur_kernel = np.array([[1,2,1],[2,4,2],[1,2,1]], dtype=np.float32) / 16
    smooth = convolve(green, blur_kernel, mode='reflect')
    sx = sobel(smooth, axis=1, mode='reflect')
    sy = sobel(smooth, axis=0, mode='reflect')
    magnitude = np.sqrt(sx**2 + sy**2)
    try:
        thresh = threshold_otsu(magnitude)
    except Exception:
        thresh = 50.0
    if thresh < 5:
        thresh = 50.0
    mask = magnitude > thresh
    if np.sum(mask) == 0:
        mask = np.ones_like(mask, dtype=bool)
    return mask

def fisher_yates_permutation(n: int, password: str) -> list:
    seed = int.from_bytes(hashlib.sha256(password.encode()).digest()[:4], 'big')
    rng = np.random.RandomState(seed)
    arr = list(range(n))
    for i in range(n-1, 0, -1):
        j = rng.randint(0, i+1)
        arr[i], arr[j] = arr[j], arr[i]
    return arr

# ---------- KRISHNA Core ----------
class KRISHNA:
    @staticmethod
    def embed(cover: np.ndarray, msg: str, pwd: str) -> np.ndarray:
        key = derive_key(pwd)
        plaintext = msg.encode('utf-8')
        nonce, ciphertext, tag = aes_gcm_encrypt(plaintext, key)
        header = build_header(ciphertext, nonce, tag, key)
        full_payload = header + ciphertext + tag
        bits = []
        for b in full_payload:
            bits.extend((b >> i) & 1 for i in range(7, -1, -1))
        edge_mask = detect_edges_otsu_sobel(cover)
        coords = np.argwhere(edge_mask)
        if len(coords) == 0:
            h, w, _ = cover.shape
            coords = np.array([(i, j) for i in range(h) for j in range(w)])
        if len(bits) > len(coords) * 3:
            raise ValueError("Message exceeds capacity.")
        perm = fisher_yates_permutation(len(coords), pwd)
        stego = cover.copy()
        bit_idx = 0
        for idx in perm:
            if bit_idx >= len(bits): break
            r, c = coords[idx]
            for ch in range(3):
                if bit_idx >= len(bits): break
                stego[r, c, ch] = (stego[r, c, ch] & 0xFE) | bits[bit_idx]
                bit_idx += 1
        return stego

    @staticmethod
    def extract(stego: np.ndarray, pwd: str) -> str:
        key = derive_key(pwd)
        edge_mask = detect_edges_otsu_sobel(stego)
        coords = np.argwhere(edge_mask)
        if len(coords) == 0:
            h, w, _ = stego.shape
            coords = np.array([(i, j) for i in range(h) for j in range(w)])
        perm = fisher_yates_permutation(len(coords), pwd)
        bits = []
        for idx in perm:
            r, c = coords[idx]
            for ch in range(3):
                bits.append(stego[r, c, ch] & 1)
        data = bytearray()
        for i in range(0, len(bits), 8):
            if i + 8 > len(bits): break
            byte = 0
            for j in range(8):
                byte = (byte << 1) | bits[i+j]
            data.append(byte)
        data = bytes(data)
        plaintext = verify_and_decrypt(data, key)
        return plaintext.decode('utf-8')

# ---------- Background Task ----------
async def run_embed_task(task_id: str, cover_arr: np.ndarray, message: str, password: str):
    try:
        stego_arr = KRISHNA.embed(cover_arr, message, password)
        our_metrics = StegoEvaluator.calculate_all_metrics(cover_arr, stego_arr, message.encode())
        
        # Save locally for immediate access
        stego_filename = f"stego_{task_id}.png"
        Image.fromarray(stego_arr).save(UPLOAD_DIR / stego_filename)
        
        models = {
            "MSB (Most Significant Bit)": MSBModel,
            "DCT (JSteg)": DCTJStegModel,
            "DWT (Haar)": DWTHaarModel,
        }
        leaderboard = [{"name": "KRISHNA (Adaptive Pixel)", **our_metrics, "is_ours": True}]
        for name, Model in models.items():
            try:
                stego = Model.embed(cover_arr, message.encode())
                mets = StegoEvaluator.calculate_all_metrics(cover_arr, stego, message.encode())
                mets.update({"name": name, "is_ours": False})
                leaderboard.append(mets)
            except: pass

        ranking = AlgorithmRanker.rank_algorithms(leaderboard)
        best_algo, recommendation = AlgorithmRanker.get_best_algorithm(leaderboard)

        # Upload to GridFS if available
        file_id = stego_filename # fallback to filename as ID if fs is not available
        if fs:
            img_bytes = io.BytesIO()
            Image.fromarray(stego_arr).save(img_bytes, format="PNG")
            img_bytes.seek(0)
            grid_id = await fs.upload_from_stream(
                stego_filename, img_bytes, metadata={"task_id": task_id, "uploadDate": datetime.utcnow()}
            )
            file_id = str(grid_id)

        tasks[task_id] = {
            "status": "done",
            "result": {
                "file_id": file_id,
                "metrics": our_metrics,
                "leaderboard": leaderboard,
                "ranking": ranking,
                "best_algorithm": best_algo,
                "recommendation": recommendation
            }
        }
    except Exception as e:
        tasks[task_id] = {"status": "failed", "error": str(e)}

# ---------- API Endpoints ----------
@app.get("/")
async def read_index():
    return FileResponse(BASE_DIR.parent / "frontend" / "index.html")

@app.post("/api/hide")
async def hide(background_tasks: BackgroundTasks, image: UploadFile = File(...), message: str = Form(...), password: str = Form(...)):
    contents = await image.read()
    if len(contents) > MAX_FILE_SIZE_MB * 1024 * 1024:
        raise HTTPException(400, "Image too large")
    try:
        cover = Image.open(io.BytesIO(contents)).convert("RGB")
    except:
        raise HTTPException(400, "Invalid image")
    cover_arr = np.array(cover)
    task_id = str(uuid.uuid4())
    tasks[task_id] = {"status": "processing"}
    background_tasks.add_task(run_embed_task, task_id, cover_arr, message, password)
    return {"task_id": task_id}

@app.get("/api/result/{task_id}")
async def get_result(task_id: str):
    if task_id not in tasks: raise HTTPException(404, "Task not found")
    return tasks[task_id]

@app.get("/api/image/{file_id}")
async def get_image(file_id: str):
    if fs:
        try:
            grid_out = await fs.open_download_stream(ObjectId(file_id))
            contents = await grid_out.read()
            return Response(content=contents, media_type="image/png")
        except: pass
    
    # Fallback to local file
    file_path = UPLOAD_DIR / file_id
    if not file_id.endswith(".png"): file_path = UPLOAD_DIR / f"{file_id}.png"
    if file_path.exists():
        return FileResponse(file_path)
    raise HTTPException(404, "Image not found")

@app.post("/api/reveal")
async def reveal(image: UploadFile = File(...), password: str = Form(...)):
    try:
        contents = await image.read()
        stego = Image.open(io.BytesIO(contents)).convert("RGB")
        msg = KRISHNA.extract(np.array(stego), password)
        return {"success": True, "message": msg}
    except Exception as e:
        raise HTTPException(400, str(e))

@app.get("/health")
async def health(): return {"status": "ok"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
