from flask import Flask, render_template, jsonify, request
import os
import pandas as pd
import joblib

# ---------------- APP SETUP ----------------
app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATA_PATH = os.path.join(BASE_DIR, "artifacts", "packets1_clean.csv")
MODEL_PATH = os.path.join(BASE_DIR, "artifacts", "model.joblib")

# ---------------- LOAD MODEL ----------------
model = joblib.load(MODEL_PATH)

FEATURES = [
    "frame.len",
    "ip.ttl",
    "udp.srcport",
    "udp.dstport"
]


# ---------------- STATE ----------------
STATE = {"capturing": False}
RESULTS = []
BLOCKED_IPS = set()
ALLOWED_IPS = set()
last_processed_row = 0

# ---------------- CORE LOGIC ----------------
def process_packets():
    global last_processed_row

    if not STATE["capturing"]:
        return

    if not os.path.exists(DATA_PATH):
        return

    df = pd.read_csv(DATA_PATH)

    if last_processed_row >= len(df):
        return

    new_rows = df.iloc[last_processed_row:]
    last_processed_row = len(df)

    for _, row in new_rows.iterrows():
        src_ip = row.get("ip.src")
        if not src_ip:
            continue
        
        X = pd.DataFrame([row[FEATURES]], columns=FEATURES)

        prob = float(model.predict_proba(X)[0][1])

        # ---- DECISION LOGIC ----
        if prob >= 0.90:
            # High confidence → auto block
            BLOCKED_IPS.add(src_ip)

        elif prob >= 0.60:
            # Medium confidence → show in main UI
            RESULTS.append({
                "ip": src_ip,
                "score": round(prob, 2),
                "threat": "Suspicious DNS Activity"
            })

        else:
            # Low confidence → auto allow
            ALLOWED_IPS.add(src_ip)

# ---------------- ROUTES ----------------
@app.get("/")
def index():
    return render_template("index.html")

@app.post("/start_capture")
def start_capture():
    STATE["capturing"] = True
    return jsonify({"ok": True})

@app.post("/stop_capture")
def stop_capture():
    STATE["capturing"] = False
    return jsonify({"ok": True})

@app.post("/reset_detection")
def reset_detection():
    STATE["capturing"] = False
    RESULTS.clear()
    BLOCKED_IPS.clear()
    ALLOWED_IPS.clear()
    global last_processed_row
    last_processed_row = 0
    return jsonify({"ok": True})

@app.get("/get_results")
def get_results():
    process_packets()
    return jsonify([
        r for r in RESULTS
        if r["ip"] not in BLOCKED_IPS and r["ip"] not in ALLOWED_IPS
    ])

@app.post("/block_ip")
def block_ip():
    ip = (request.get_json() or {}).get("ip")
    if ip:
        BLOCKED_IPS.add(ip)
        RESULTS[:] = [r for r in RESULTS if r["ip"] != ip]
    return jsonify({"blocked": sorted(BLOCKED_IPS)})

@app.post("/allow_ip")
def allow_ip():
    ip = (request.get_json() or {}).get("ip")
    if ip:
        ALLOWED_IPS.add(ip)
        RESULTS[:] = [r for r in RESULTS if r["ip"] != ip]
    return jsonify({"allowed": sorted(ALLOWED_IPS)})

@app.post("/inspect_ip")
def inspect_ip():
    ip = (request.get_json() or {}).get("ip")
    return jsonify({"ip": ip})

@app.get("/blocked_ips")
def blocked_ips_page():
    return render_template("blocked_ips.html", ips=sorted(BLOCKED_IPS))

@app.get("/allowed_ips")
def allowed_ips_page():
    return render_template("allowed_ips.html", ips=sorted(ALLOWED_IPS))
from flask import redirect, url_for

@app.post("/unblock_recheck")
def unblock_recheck():
    ip = request.form.get("ip")

    if ip and ip in BLOCKED_IPS:
        BLOCKED_IPS.remove(ip)

        # Put it back into main results for analyst review
        RESULTS.append({
            "ip": ip,
            "score": 0.75,
            "threat": "Rechecked – Manual Review"
        })

    return redirect(url_for("index"))


# ---------------- MAIN ----------------
if __name__ == "__main__":
    app.run(debug=True)
