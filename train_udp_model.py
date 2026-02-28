import pandas as pd
from sklearn.ensemble import RandomForestClassifier
import joblib

FEATURES = [
    "frame.len",
    "ip.ttl",
    "udp.srcport",
    "udp.dstport"
]

# Load cleaned packet data
df = pd.read_csv("artifacts/packets1_clean.csv")

# Simple heuristic label:
# DNS traffic (dst port 53) = benign (0)
# Others = suspicious (1)
df["label"] = (df["udp.dstport"] != 53).astype(int)

X = df[FEATURES]
y = df["label"]

model = RandomForestClassifier(n_estimators=100, random_state=42)
model.fit(X, y)

joblib.dump(model, "artifacts/model.joblib")

print("UDP model trained and saved")
