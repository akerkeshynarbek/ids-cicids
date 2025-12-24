import pandas as pd
import glob
from sklearn.model_selection import train_test_split, GridSearchCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
from joblib import dump

print("[*] Loading dataset...")

files = glob.glob("../data/*.csv")
df = pd.concat((pd.read_csv(f) for f in files), ignore_index=True)

df.columns = df.columns.str.strip()

print("[DEBUG] Available columns:")
print(df.columns.tolist())

print("[*] Filtering labels...")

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
df.drop(columns=['Label'], inplace=True)

print("[*] Cleaning data...")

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

print("[*] Splitting dataset...")

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

print("[*] Training model with GridSearchCV...")

rf = RandomForestClassifier(random_state=42, n_jobs=2)

param_grid = {
    "n_estimators": [100],
    "max_depth": [20],
    "min_samples_split": [2]
}


grid = GridSearchCV(
    rf,
    param_grid,
    cv=3,
    scoring="f1_weighted",
    verbose=2
)

grid.fit(X_train, y_train)
model = grid.best_estimator_

print("[*] Evaluation results:")
print(classification_report(y_test, model.predict(X_test)))

dump(model, "../model/ids_model.joblib")
print("[+] Model saved to model/ids_model.joblib")
