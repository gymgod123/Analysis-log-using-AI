import os
import io
import re
import json
import duckdb
import pandas as pd
from datetime import time
from fastapi import FastAPI, HTTPException, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from dotenv import load_dotenv

# ── Config ────────────────────────────────────────────────────────────────────
load_dotenv()
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
SHOW_SQL = os.getenv("SHOW_SQL", "1") == "1"   # Đặt SHOW_SQL=0 để ẩn block SQL trong câu trả lời

try:
    import google.generativeai as genai
    _HAS_GEMINI = bool(GEMINI_API_KEY)
    if _HAS_GEMINI:
        genai.configure(api_key=GEMINI_API_KEY)
        GEMINI_MODEL = "gemini-2.5-flash"
except Exception:
    _HAS_GEMINI = False
    GEMINI_MODEL = None

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], allow_credentials=True,
    allow_methods=["*"], allow_headers=["*"],
)

# ── Globals (in-memory) ───────────────────────────────────────────────────────
DF: pd.DataFrame | None = None
CON: duckdb.DuckDBPyConnection | None = None
TABLE = "logs"

# ── Models ────────────────────────────────────────────────────────────────────
class ChatRequest(BaseModel):
    message: str
    context: dict | None = None

# ── Helpers ───────────────────────────────────────────────────────────────────
def _normalize_columns(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df.columns = [str(c).strip().lower() for c in df.columns]

    aliases = {
        "user": ["user", "username", "targetuser", "account"],
        "ip": ["ip", "sourceip", "srcip", "workstationname", "clientip"],
        "eventid": ["eventid", "event_id", "id"],
        "status": ["status", "result", "outcome"],
        "timestamp": ["timestamp", "time", "datetime", "log_time"],
        "description": ["description", "message", "detail", "note"],
    }

    def pick(name):
        for a in aliases[name]:
            if a in df.columns:
                return a
        return None

    colmap = {}
    for standard in ["user", "ip", "eventid", "status", "timestamp", "description"]:
        src = pick(standard)
        if src:
            colmap[src] = standard
    df = df.rename(columns=colmap)

    required = ["timestamp", "user", "ip", "eventid", "status"]
    missing = [c for c in required if c not in df.columns]
    if missing:
        raise HTTPException(status_code=400, detail=f"Thiếu cột bắt buộc: {', '.join(missing)}")

    df["timestamp"] = pd.to_datetime(df["timestamp"], errors="coerce")
    df = df.dropna(subset=["timestamp"])

    df["status"] = df["status"].astype(str).str.lower().str.strip()
    df["status"] = df["status"].replace({
        "success": "success", "ok": "success", "succeeded": "success",
        "failed": "failure", "fail": "failure", "error": "failure"
    })

    for c in ["description"]:
        if c not in df.columns:
            df[c] = ""

    for c in ["signals", "type", "time_range"]:
        if c not in df.columns:
            df[c] = ""

    df = df.sort_values("timestamp").reset_index(drop=True)
    return df


def _outside_work_hours_mask(ts: pd.Series, start=time(8, 0), end=time(18, 0)) -> pd.Series:
    t = ts.dt.time
    return ~((t >= start) & (t <= end))


def _five_failed_in_5m(df: pd.DataFrame) -> pd.DataFrame:
    """Đánh dấu chuỗi >=5 thất bại trong 5 phút theo (user,ip)."""
    w_seconds = 5 * 60
    g = df.sort_values("timestamp").groupby(["user", "ip"], dropna=False)
    marks = pd.Series(False, index=df.index)
    for _, part in g:
        part_idx = part.index
        part_ts = part["timestamp"].astype("int64") // 10**9
        part_fail = (part["status"] == "failure").values

        left = 0
        for right in range(len(part)):
            while part_ts.iloc[right] - part_ts.iloc[left] > w_seconds:
                left += 1
            window_len = right - left + 1
            if window_len >= 5 and part_fail[left:right+1].sum() >= 5:
                marks.loc[part_idx[left:right+1]] = True
    out = df.copy()
    out["five_failed_5m"] = marks
    return out


def _build_anomalies(df: pd.DataFrame) -> list[dict]:
    mask_out = _outside_work_hours_mask(df["timestamp"])
    out_rows = df[mask_out].copy()
    out_rows.loc[:, "signals"] = out_rows["signals"].astype(str).apply(
        lambda s: "outside_work_hours" if not s else f"{s}|outside_work_hours"
    )
    out_rows.loc[:, "type"] = "outside_work_hours"

    tmp = _five_failed_in_5m(df)
    fail_rows = tmp[tmp["five_failed_5m"]].copy()
    fail_rows.loc[:, "signals"] = fail_rows["signals"].astype(str).apply(
        lambda s: "5_failed_in_5m" if not s else f"{s}|5_failed_in_5m"
    )
    fail_rows.loc[:, "type"] = "5_failed_in_5m"

    all_rows = pd.concat([out_rows, fail_rows], ignore_index=True)
    all_rows["time_range"] = ""

    view = all_rows[[
        "type", "user", "ip", "timestamp", "signals", "time_range", "eventid", "status", "description"
    ]].copy()
    view["timestamp"] = view["timestamp"].dt.strftime("%Y-%m-%d %H:%M:%S")
    view["signals"] = view["signals"].astype(str).str.split("|").apply(
        lambda xs: "|".join(sorted(set([x for x in xs if x])))
    )

    items = []
    for _, r in view.head(300).iterrows():
        items.append({
            "type": r["type"],
            "user": r["user"],
            "ip": r["ip"],
            "time": r["timestamp"],
            "time_range": r["time_range"],
            "signals": [s for s in str(r["signals"]).split("|") if s],
        })
    return items


def _summary_text(df: pd.DataFrame, anomalies: list[dict]) -> str:
    total = len(df)
    users = df["user"].nunique()
    fails = int((df["status"] == "failure").sum())
    outs = sum("outside_work_hours" in it["signals"] for it in anomalies)
    f5m = sum("5_failed_in_5m" in it["signals"] for it in anomalies)
    return (
        f"Tổng quan: {total} sự kiện, {users} users, {fails} thất bại. "
        f"Bất thường: ngoài giờ {outs}, 5_failed_in_5m {f5m}."
    )


def _start_duckdb(df: pd.DataFrame):
    global CON
    if CON:
        try:
            CON.close()
        except Exception:
            pass
    CON = duckdb.connect()
    CON.register(TABLE, df)


def _run_sql(sql: str) -> pd.DataFrame:
    if not CON:
        raise HTTPException(status_code=400, detail="Chưa có dữ liệu. Hãy upload CSV trước.")
    return CON.execute(sql).df()


# ── Gemini LLM helpers ────────────────────────────────────────────────────────
ROUTING_HINT = """
Bạn là trợ lý security & SQL. Với câu hỏi về file CSV log (bảng 'logs'), nếu có thể hãy trả về câu lệnh SQL
giữa cặp ```sql ... ``` để truy vấn, sau đó thêm một dòng 'EXPLAIN:' ngắn (tiếng Việt).
Schema cột chuẩn: timestamp (TIMESTAMP), user (TEXT), ip (TEXT), eventid (TEXT), status (TEXT), description (TEXT).
Một số ví dụ:
- 'trong file có bao nhiêu users' -> ```sql SELECT COUNT(DISTINCT user) AS users FROM logs; ```
- 'đếm số sự kiện thất bại' -> ```sql SELECT COUNT(*) AS failures FROM logs WHERE status='failure'; ```
- 'lọc các đăng nhập ngoài giờ' -> ```sql SELECT * FROM logs WHERE strftime(timestamp, '%H:%M:%S')<'08:00:00' OR strftime(timestamp, '%H:%M:%S')>'18:00:00' ORDER BY timestamp LIMIT 200; ```
- '20 user xuất hiện nhiều nhất' -> ```sql SELECT user, COUNT(*) AS cnt FROM logs GROUP BY user ORDER BY cnt DESC LIMIT 20; ```
Nếu câu hỏi không cần SQL (ví dụ: 'có gì bất thường?'), hãy trả lời trực tiếp ngắn gọn.
Trả về tiếng Việt.
"""

SQL_BLOCK_RE = re.compile(r"```sql\s*(.*?)```", re.IGNORECASE | re.DOTALL)

def llm_route_and_plan(question: str, df: pd.DataFrame) -> dict:
    """Trả về {'route': 'sql'|'text', 'sql': str|None, 'explain': str|None}"""
    q = question.lower().strip()
    heuristics: list[tuple[re.Pattern, str]] = [
        (re.compile(r"\bbao nhiêu\s+users?\b"), "SELECT COUNT(DISTINCT user) AS users FROM logs;"),
        (re.compile(r"\b(tổng|tong)\s*quan\b"), "SELECT COUNT(*) AS events, COUNT(DISTINCT user) AS users, SUM(CASE WHEN status='failure' THEN 1 ELSE 0 END) AS failures FROM logs;"),
(re.compile(r"\b(ip).*(thất bại|that bai|failure)|"
                r"(thất bại|that bai|failure).*(ip)\b"),
     "SELECT ip, COUNT(*) AS failures FROM logs WHERE status='failure' GROUP BY ip ORDER BY failures DESC LIMIT 50;"),

    # user thất bại
    (re.compile(r"\b(ai|user|username|tài khoản).*(thất bại|that bai|failure)|"
                r"(thất bại|that bai|failure).*(ai|user|username|tài khoản)\b"),
     "SELECT \"user\", COUNT(*) AS failures FROM logs WHERE status='failure' GROUP BY \"user\" ORDER BY failures DESC LIMIT 50;"),

    # fallback: chỉ đếm
    (re.compile(r"\b(thất bại|that bai|failure)\b"),
     "SELECT COUNT(*) AS failures FROM logs WHERE status='failure';"),        (re.compile(r"\b(ngoài|ngoai)\s*giờ\b"), "SELECT * FROM logs WHERE strftime(timestamp, '%H:%M:%S')<'08:00:00' OR strftime(timestamp, '%H:%M:%S')>'18:00:00' ORDER BY timestamp LIMIT 200;"),
        (re.compile(r"\b(top|nhiều nhất|xuat hien nhieu)\b.*\buser\b"), "SELECT user, COUNT(*) AS cnt FROM logs GROUP BY user ORDER BY cnt DESC LIMIT 20;"),
    ]
    for pat, sql in heuristics:
        if pat.search(q):
            return {"route": "sql", "sql": sql, "explain": "Heuristic."}

    if not _HAS_GEMINI:
        return {"route": "text", "text": "Mình chưa suy ra được truy vấn. Bạn có thể hỏi: • 'trong file có bao nhiêu users', • 'đếm số sự kiện thất bại', • 'lọc các đăng nhập ngoài giờ', • '20 user xuất hiện nhiều nhất' …"}

    sample = df.head(100).to_dict(orient="records")
    sample_str = json.dumps(sample, ensure_ascii=False, default=str)

    prompt = (
        ROUTING_HINT
        + "\n\nSAMPLE_ROWS (3 dòng đầu):\n"
        + sample_str
        + "\n\nQUESTION:\n"
        + question
        + "\n\nHãy trả về kết quả theo hướng dẫn ở trên."
    )

    model = genai.GenerativeModel(GEMINI_MODEL)
    resp = model.generate_content(prompt, generation_config={"temperature": 0})
    text = (resp.text or "").strip()
    if not text:
        return {"route": "text", "text": "Mình chưa tạo được câu trả lời từ LLM."}

    m = SQL_BLOCK_RE.search(text)
    if m:
        sql = m.group(1).strip().rstrip(";") + ";"
        explain = ""
        if "EXPLAIN:" in text:
            explain = text.split("EXPLAIN:", 1)[-1].strip()
        return {"route": "sql", "sql": sql, "explain": explain or "Theo LLM."}
    return {"route": "text", "text": text}


def _fmt_table(df: pd.DataFrame, max_rows=30) -> str:
    if df.empty:
        return "(Không có dòng nào phù hợp.)"
    sample = df.head(max_rows).astype(str)
    return sample.to_string(index=False)


# ── Endpoints ─────────────────────────────────────────────────────────────────
@app.post("/api/upload")
def upload(file: UploadFile = File(...)):
    global DF
    try:
        raw = file.file.read()
        df = pd.read_csv(io.BytesIO(raw))
        if isinstance(df.columns, pd.MultiIndex):
            df.columns = ["_".join([str(x) for x in tup if str(x) != "None"]).strip("_") for tup in df.columns.values]
        df = _normalize_columns(df)

        anomalies = _build_anomalies(df)
        summary = _summary_text(df, anomalies)

        _start_duckdb(df)
        DF = df

        return {
            "ok": True,
            "summary": summary,
            "columns": list(df.columns),
            "anomalies": anomalies,
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=400, detail=f"Lỗi xử lý CSV: {e}")


@app.post("/api/chat")
def chat(req: ChatRequest):
    if DF is None:
        raise HTTPException(status_code=400, detail="Chưa có dữ liệu. Hãy upload CSV trước.")

    question = (req.message or "").strip()
    if not question:
        raise HTTPException(status_code=400, detail="Thiếu message.")

    plan = llm_route_and_plan(question, DF)

    if plan.get("route") == "sql":
        try:
            sql = plan["sql"]
            result = _run_sql(sql)
            table_txt = _fmt_table(result)
            explain = plan.get("explain", "")

            parts = []
            # Ẩn/hiện block SQL theo biến môi trường SHOW_SQL
            if SHOW_SQL:
                parts.append(f"SQL:\n```sql\n{sql}\n```")
            if explain:
                parts.append(f"Giải thích: {explain}")
            parts.append(f"\nKết quả (tối đa 30 dòng):\n{table_txt}")

            reply = "\n".join(parts)
            return {"reply": reply}
        except Exception as e:
            return {"reply": f"Mình đã sinh SQL nhưng chạy lỗi: {e}\nBạn có thể yêu cầu mình sửa câu lệnh khác."}

    return {"reply": plan.get("text", "Mình chưa có câu trả lời.")}


@app.get("/api/ping_gemini")
def ping_gemini():
    return {"has_gemini": _HAS_GEMINI, "model": GEMINI_MODEL if _HAS_GEMINI else None}
