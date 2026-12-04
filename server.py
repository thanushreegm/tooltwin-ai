"""ToolTwin AI - Runtime Behavioral Monitoring and Anomaly Detection for AI-Agent Tools.
Team NeuralShield | Academic prototype (simulated data, simulated blocking).

Two separate detectors are used:
  1. Isolation Forest + contextual rules  -> behaviour of simulated tool activity.
  2. Regex-based content inspector        -> sensitive data inside uploaded files.
Isolation Forest does NOT identify personal information.
"""
import csv, io, os, re, threading
from datetime import datetime, timedelta

import numpy as np
import pandas as pd
from flask import Flask, jsonify, request, send_from_directory, Response
from sklearn.ensemble import IsolationForest
from sklearn.metrics import (accuracy_score, confusion_matrix, precision_recall_fscore_support, roc_auc_score)
from werkzeug.exceptions import RequestEntityTooLarge
from werkzeug.utils import secure_filename

MAX_BYTES = 5 * 1024 * 1024  # 5 MB upload limit
app = Flask(__name__, static_folder=None)
app.config["MAX_CONTENT_LENGTH"] = MAX_BYTES + 200 * 1024

FEATURES = ["tool_calls", "file_access", "perm_changes", "data_mb"]
CEILING = {"tool_calls": 200, "file_access": 60, "perm_changes": 12, "data_mb": 10000}
TOOLS = {"FileAccess": "Bulk File Read", "DB_Runner": "Database Query", "APIGateway": "External API Call",
         "ChatGPT_Agent": "Agent Tool Invocation", "EmailSender": "Outbound Email"}
ACTION = {"low": "Allow", "medium": "Warn / Request Approval", "high": "Simulated Block"}
APPROVAL = {"low": "N/A", "medium": "PENDING", "high": "BLOCKED (simulated)"}

LOCK = threading.Lock()
EVENTS = []


# ------------------------------------------------------------------ CORS
# Lets the dashboard work even when index.html is opened from another origin
# (VS Code Live Server on :5500, or a file:// page). Preflight OPTIONS requests
# are answered automatically by Flask; this adds the headers to every response.
@app.after_request
def add_cors_headers(resp):
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    return resp


# ---------------------------------------------------------------- ML + rules
def sample(kind, rng):
    r = {"normal": ((3, 30), (0, 8), (0, 1), (10, 300)),
         "mid": ((40, 80), (10, 25), (2, 4), (1000, 4500)),
         "attack": ((80, 200), (25, 60), (5, 12), (6000, 9500))}[kind]
    return {f: int(rng.integers(lo, hi + 1)) for f, (lo, hi) in zip(FEATURES, r)}


def train_model():
    rng = np.random.default_rng(42)
    rows = [sample("normal", rng) for _ in range(540)] + [sample("attack", rng) for _ in range(60)]
    model = IsolationForest(n_estimators=150, contamination=0.1, random_state=42)
    model.fit(pd.DataFrame(rows)[FEATURES])
    return model


MODEL = train_model()


def classify(f, score, anomalous):
    """Contextual rules engine combined with the Isolation Forest verdict."""
    reasons, severe, mild = [], 0, 0
    if f["data_mb"] >= 6000:
        severe += 1; reasons.append(f"Data transfer {f['data_mb']} MB exceeds 6000 MB high-risk limit")
    elif f["data_mb"] >= 1000:
        mild += 1; reasons.append(f"Data transfer {f['data_mb']} MB above 1000 MB baseline")
    if f["perm_changes"] >= 5:
        severe += 1; reasons.append(f"{f['perm_changes']} permission changes in one window")
    elif f["perm_changes"] >= 2:
        mild += 1; reasons.append(f"{f['perm_changes']} permission changes (normal is 0-1)")
    if f["file_access"] >= 25:
        severe += 1; reasons.append(f"{f['file_access']} file accesses (bulk access pattern)")
    elif f["file_access"] >= 10:
        mild += 1; reasons.append(f"{f['file_access']} file accesses above baseline")
    if f["tool_calls"] >= 80:
        severe += 1; reasons.append(f"{f['tool_calls']} tool calls (burst frequency)")
    elif f["tool_calls"] >= 40:
        mild += 1; reasons.append(f"{f['tool_calls']} tool calls above baseline")
    if anomalous:
        reasons.insert(0, f"Isolation Forest flagged an outlier (anomaly score {score:.2f})")
    if severe >= 2 or (anomalous and severe >= 1):
        risk = "high"
    elif anomalous or severe >= 1 or mild >= 2:
        risk = "medium"
    else:
        risk = "low"
    if not reasons:
        reasons = ["Behaviour within learned normal baseline"]
    return risk, "; ".join(reasons)


def add_event(tool, etype, risk, reason, f, score, detector, when=None):
    with LOCK:
        ev = {"id": f"EVT-{len(EVENTS) + 1:04d}",
              "timestamp": (when or datetime.now()).strftime("%Y-%m-%d %H:%M:%S"),
              "tool": tool, "event_type": etype, "risk": risk,
              "action": ACTION[risk], "approval": APPROVAL[risk], "reason": reason,
              "score": None if score is None else round(float(score), 3), "detector": detector, **f}
        EVENTS.append(ev)
        return ev


def generate(rng, when=None):
    kind = str(rng.choice(["normal", "mid", "attack"], p=[0.5, 0.25, 0.25]))
    f = sample(kind, rng)
    X = pd.DataFrame([f])[FEATURES]
    score = -MODEL.score_samples(X)[0]
    risk, reason = classify(f, score, MODEL.predict(X)[0] == -1)
    tool = str(rng.choice(list(TOOLS)))
    etype = "Permission Escalation" if f["perm_changes"] >= 5 else TOOLS[tool]
    return add_event(tool, etype, risk, reason, f, score, "Isolation Forest + contextual rules", when)


def seed():
    rng = np.random.default_rng(7)
    for i in range(10):
        generate(rng, datetime.now() - timedelta(minutes=(10 - i) * 3))


START_EMPTY = True  # True = dashboard starts at 0 activities. Set False to start with 10 demo activities.
if not START_EMPTY:
    seed()


# ------------------------------------------------------------ file inspector
def luhn(num):
    d = [int(c) for c in num][::-1]
    return (sum(d[0::2]) + sum(sum(divmod(x * 2, 10)) for x in d[1::2])) % 10 == 0


PATTERNS = [  # (key, label, regex, severity) - high-severity first so they mask overlaps
    ("secret", "Secret key / token / private key",
     r"(?i)\b(?:secret[_ -]?key|client[_ -]?secret|access[_ -]?token|private[_ -]?key)\b\s*[:=]\s*\S+|-----BEGIN [A-Z ]*PRIVATE KEY-----", "high"),
    ("apikey", "API key",
     r"(?i)\bapi[_ -]?key\b\s*[:=]\s*\S+|\bAKIA[0-9A-Z]{16}\b|\bsk-[A-Za-z0-9]{20,}\b", "high"),
    ("password", "Password", r"(?i)\b(?:password|passwd|pwd)\b\s*[:=]\s*\S+", "high"),
    ("card", "Payment-card-like number", r"(?<!\d)(?:\d[ -]?){12,15}\d(?!\d)", "high"),
    ("aadhaar", "Aadhaar-like number", r"(?<!\d)[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?!\d)", "high"),
    ("email", "Email address", r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", "medium"),
    ("phone", "Phone number", r"(?<!\d)(?:\+91[ -]?)?[6-9]\d{4}[ -]?\d{5}(?!\d)", "medium"),
    ("conf", "Confidential / private indicator",
     r"(?i)\b(?:confidential|private information|internal use only|strictly private|do not distribute|top secret)\b", "medium"),
]


def scan(text):
    work, findings = text, []
    for key, label, rx, sev in PATTERNS:
        lines, count = [], 0
        for m in re.finditer(rx, work):
            if key == "card" and not luhn(re.sub(r"\D", "", m.group())):
                continue
            count += 1
            ln = text.count("\n", 0, m.start()) + 1
            if ln not in lines:
                lines.append(ln)
        if count:
            findings.append({"key": key, "label": label, "count": count, "severity": sev, "lines": lines[:6]})
            work = re.sub(rx, lambda m: " " * len(m.group()), work)  # mask so patterns don't double count
    return findings


def extract_text(name, data):
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext not in ("txt", "csv", "pdf", "docx"):
        raise ValueError("Unsupported file type. Please upload TXT, CSV, PDF or DOCX.")
    if ext == "txt":
        return ext, data.decode("utf-8", errors="ignore")
    if ext == "csv":
        try:
            df = pd.read_csv(io.BytesIO(data), dtype=str, keep_default_na=False)
            return ext, "\n".join([" , ".join(map(str, df.columns))] + [" , ".join(r) for r in df.values.tolist()])
        except Exception:
            return ext, data.decode("utf-8-sig", errors="ignore")
    if ext == "pdf":
        if not data.startswith(b"%PDF"):
            raise ValueError("This file is not a valid PDF.")
        from pypdf import PdfReader
        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted:
            raise ValueError("Encrypted PDFs cannot be inspected.")
        return ext, "\n".join((p.extract_text() or "") for p in reader.pages[:200])
    if not data.startswith(b"PK"):
        raise ValueError("This file is not a valid DOCX.")
    from docx import Document
    doc = Document(io.BytesIO(data))
    parts = [p.text for p in doc.paragraphs]
    for t in doc.tables:
        for row in t.rows:
            parts.append(" , ".join(c.text for c in row.cells))
    return ext, "\n".join(parts)


@app.post("/api/inspect")
def inspect():
    up = request.files.get("file")
    if not up or not up.filename:
        return jsonify(error="No file received. Choose a file and try again."), 400
    data = up.read()  # kept in memory only: the file is never saved, modified or deleted
    if len(data) == 0:
        return jsonify(error="The file is empty."), 400
    if len(data) > MAX_BYTES:
        return jsonify(error="File is larger than the 5 MB limit."), 413
    name = secure_filename(up.filename) or "uploaded_file"
    try:
        ext, text = extract_text(name, data)
    except ValueError as e:
        return jsonify(error=str(e)), 415
    except Exception:
        return jsonify(error="The file could not be read. It may be corrupted."), 422
    if not text.strip():
        return jsonify(error="No readable text found (scanned image PDFs are not supported)."), 422

    findings = scan(text)
    sev = {f["severity"] for f in findings}
    risk = "high" if "high" in sev else "medium" if "medium" in sev else "low"
    summary_txt = ", ".join(f"{f['count']} x {f['label']}" for f in findings)
    if risk == "low":
        msg = "File inspection completed. No configured sensitive-data indicators detected."
    elif risk == "medium":
        msg = f"Flagged as suspicious because the file contains: {summary_txt}. Human review is required."
    else:
        msg = f"Sensitive data indicators detected: {summary_txt}. File operation BLOCKED (simulated)."
    ev = add_event("FileInspector", "Custom File Inspection", risk,
                   msg if findings else "No configured sensitive-data indicators found",
                   {"tool_calls": 1, "file_access": 1, "perm_changes": 0, "data_mb": round(len(data) / 1048576, 3)},
                   None, "Content inspector (regex rules)")
    return jsonify(file=name, size_kb=round(len(data) / 1024, 1), type=ext.upper(), chars=len(text),
                   risk=risk, label={"low": "SAFE", "medium": "SUSPICIOUS", "high": "SENSITIVE DATA"}[risk],
                   action={"low": "ALLOW", "medium": "REQUEST HUMAN APPROVAL", "high": "BLOCKED"}[risk],
                   message=msg, findings=findings, event=ev,
                   note="Academic prototype: blocking is simulated inside this dashboard only. No operating-system "
                        "file protection is applied, and your original file is never saved, changed or deleted.")


# ---------------------------------------------------------------------- API
def filtered(args):
    q, risk, tool = args.get("q", "").strip().lower(), args.get("risk", "all"), args.get("tool", "all")
    with LOCK:
        items = list(reversed(EVENTS))
    return [e for e in items if (risk == "all" or e["risk"] == risk) and (tool == "all" or e["tool"] == tool)
            and (not q or q in " ".join(str(v) for v in e.values()).lower())]


@app.get("/")
def home():
    return send_from_directory(app.root_path, "index.html")


@app.get("/status")
def status():
    return jsonify(project="ToolTwin AI", status="Active", mode="Simulated Monitoring", events=len(EVENTS))


@app.get("/api/summary")
def summary():
    with LOCK:
        evs = list(EVENTS)
    c = {r: sum(e["risk"] == r for e in evs) for r in ("low", "medium", "high")}
    total = len(evs)
    ml = pd.DataFrame([e for e in evs if e["detector"].startswith("Isolation")])
    bars = {f: round(min(100, float(ml[f].mean()) / CEILING[f] * 100), 1) if len(ml) else 0 for f in FEATURES}
    pending = sum(e["approval"] == "PENDING" for e in evs)
    pct = round(c["high"] / total * 100) if total else 0

    def cum(pred):  # running count over events, last 12 points (for the card sparklines)
        out, n = [], 0
        for e in evs:
            n += 1 if pred(e) else 0
            out.append(n)
        return out[-12:]
    trend = {"total": cum(lambda e: True), "low": cum(lambda e: e["risk"] == "low"),
             "suspicious": cum(lambda e: e["risk"] != "low"), "high": cum(lambda e: e["risk"] == "high")}
    return jsonify(trend=trend, total=total, low=c["low"], medium=c["medium"], high=c["high"],
                   suspicious=c["medium"] + c["high"], pending=pending, bars=bars,
                   insights=[f"{pct}% of activities are classified as High Risk.",
                             f"ToolTwin AI flagged {c['medium'] + c['high']} suspicious activities (Isolation Forest + rules).",
                             f"Monitor & block high-risk events (simulated); {pending} awaiting human approval."])


@app.get("/api/events")
def events():
    items = filtered(request.args)
    lim = request.args.get("limit", type=int)
    with LOCK:
        tools = sorted({e["tool"] for e in EVENTS})
    return jsonify(events=items[:lim] if lim else items, total=len(items), tools=tools)


@app.get("/api/threats")
def threats():
    items = [e for e in filtered({}) if e["risk"] in ("medium", "high")]
    return jsonify(events=items, total=len(items))


@app.post("/api/simulate")
def simulate():
    n = (request.get_json(silent=True) or {}).get("count", 3)
    if not isinstance(n, int) or not 1 <= n <= 20:
        return jsonify(error="count must be a whole number from 1 to 20."), 400
    rng = np.random.default_rng()
    return jsonify(events=[generate(rng) for _ in range(n)])


@app.post("/api/events/<eid>/decision")
def decision(eid):
    d = (request.get_json(silent=True) or {}).get("decision")
    if d not in ("approve", "reject"):
        return jsonify(error="decision must be 'approve' or 'reject'."), 400
    with LOCK:
        ev = next((e for e in EVENTS if e["id"] == eid), None)
        if not ev:
            return jsonify(error="Event not found."), 404
        if ev["risk"] == "high":
            return jsonify(error="High-risk events are blocked and cannot be approved."), 403
        if ev["approval"] != "PENDING":
            return jsonify(error="This event is not awaiting approval."), 409
        ev["approval"] = "APPROVED" if d == "approve" else "REJECTED"
        ev["action"] = "Allowed by human reviewer" if d == "approve" else "Rejected by human reviewer"
        return jsonify(event=ev)


_EVAL = None


def evaluate():
    """Measure the full pipeline (Isolation Forest + rules) on a fixed, labelled, simulated test set."""
    global _EVAL
    if _EVAL:
        return _EVAL
    rng = np.random.default_rng(99)
    kinds = ["normal"] * 150 + ["mid"] * 75 + ["attack"] * 75
    rows = [sample(k, rng) for k in kinds]
    X = pd.DataFrame(rows)[FEATURES]
    scores, anom = -MODEL.score_samples(X), MODEL.predict(X) == -1
    truth = ["low" if k == "normal" else "medium" if k == "mid" else "high" for k in kinds]
    pred = [classify(r, s, a)[0] for r, s, a in zip(rows, scores, anom)]
    order = ["low", "medium", "high"]
    p, r, f, sup = precision_recall_fscore_support(truth, pred, labels=order, zero_division=0)
    bp, br, bf, _ = precision_recall_fscore_support([t != "low" for t in truth], [x != "low" for x in pred],
                                                    average="binary", zero_division=0)
    pc = lambda v: round(float(v) * 100, 1)
    _EVAL = {"samples": len(kinds), "accuracy": pc(accuracy_score(truth, pred)),
             "matrix": confusion_matrix(truth, pred, labels=order).tolist(),
             "classes": [{"name": n, "precision": pc(a), "recall": pc(b), "f1": pc(c), "support": int(d)}
                         for n, a, b, c, d in zip(order, p, r, f, sup)],
             "binary": {"precision": pc(bp), "recall": pc(br), "f1": pc(bf)},
             "auc": round(float(roc_auc_score([t == "high" for t in truth], scores)), 3),
             "note": "Measured on 300 freshly simulated, labelled activities (150 normal, 75 medium-type, 75 attack-type) "
                     "with a fixed random seed. Labels come from the simulator's scenarios, so these scores show how well "
                     "the pipeline recovers known scenarios, not accuracy on real-world tool traffic. 'Suspicious' means "
                     "medium or high. ROC-AUC measures Isolation Forest scores alone for separating attack-type activity."}
    return _EVAL


@app.get("/api/evaluation")
def evaluation():
    return jsonify(evaluate())


@app.post("/api/reset")
def reset():
    """Clear all simulated activity so the dashboard starts again from zero."""
    with LOCK:
        EVENTS.clear()
    return jsonify(ok=True, total=0)


@app.get("/api/export.csv")
def export():
    cols = ["id", "timestamp", "tool", "event_type", "risk", "action", "approval", "tool_calls",
            "file_access", "perm_changes", "data_mb", "score", "detector", "reason"]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(cols)
    for e in filtered(request.args):
        # prefix a quote on values that could be run as spreadsheet formulas (CSV injection guard)
        w.writerow([("'" + str(e[c])) if str(e[c]) and str(e[c])[0] in "=+-@" else e[c] for c in cols])
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=tooltwin_activity.csv"})


@app.errorhandler(RequestEntityTooLarge)
def too_large(_):
    return jsonify(error="File is larger than the 5 MB limit."), 413


if __name__ == "__main__":
    # Locally: http://127.0.0.1:5050. On a host that sets PORT, listen on all interfaces instead.
    port = int(os.environ.get("PORT", 5050))
    host = "0.0.0.0" if "PORT" in os.environ else "127.0.0.1"
    print("\n=== ToolTwin AI (latest build: reset + evaluation) ===")
    print(f"Open this address in your browser:     http://127.0.0.1:{port}\n")
    app.run(host=host, port=port, debug=False)