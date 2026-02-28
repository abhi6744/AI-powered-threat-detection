from sklearn.preprocessing import LabelEncoder
import joblib

le = LabelEncoder()
le.fit(["BENIGN", "Web Attack Brute Force", "Web Attack XSS", "Web Attack Sql Injection", "Normal"])
joblib.dump(le, 'label_encoder.pkl')
print("✅ label_encoder.pkl created in root!")
print("Classes:", le.classes_)
