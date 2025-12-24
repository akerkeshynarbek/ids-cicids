import pandas as pd
import glob
from joblib import load
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score

model = load("../model/ids_model.joblib")

files = glob.glob("../data/*.csv")
df = pd.concat((pd.read_csv(f) for f in files), ignore_index=True)

# Normalizing column names (IMPORTANT)
df.columns = df.columns.str.strip()


allowed_labels = [
    'BENIGN',
    'PortScan',
    'SSH-Patator',
    'DoS slowloris',
    'DoS GoldenEye',
    'DDoS'
]

df = df[df['Label'].isin(allowed_labels)]

label_map = {
    'BENIGN': 0,
    'PortScan': 1,
    'SSH-Patator': 2,
    'DoS slowloris': 3,
    'DoS GoldenEye': 3,
    'DDoS': 3
}

df['label'] = df['Label'].map(label_map)

df.replace([float('inf'), -float('inf')], 0, inplace=True)
df.fillna(0, inplace=True)

features = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Flow Bytes/s",
    "Packet Length Mean",
    "Packet Length Std",
    "Fwd Packets/s",
    "Bwd Packets/s"
]

X = df[features]
y = df['label']

y_pred = model.predict(X)

print("\nAccuracy:", accuracy_score(y, y_pred))
print("\nClassification Report:")
print(classification_report(y, y_pred))
print("\nConfusion Matrix:")
print(confusion_matrix(y, y_pred))
