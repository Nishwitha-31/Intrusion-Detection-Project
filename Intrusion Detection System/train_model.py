import os
import numpy as np
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score

# -----------------------------
# STEP 1: Prepare dataset
# -----------------------------

X = []
y = []

base_path = "."

attack_folders = ["DOS", "FUZZY", "GEAR", "RPM"]
normal_folder = "NORMAL"

# Attack samples
for folder in attack_folders:
    folder_path = os.path.join(base_path, folder)
    for file in os.listdir(folder_path):
        X.append([1])   # attack pattern
        y.append(1)

# Normal samples
normal_path = os.path.join(base_path, normal_folder)
for file in os.listdir(normal_path):
    X.append([0])   # normal pattern
    y.append(0)

X = np.array(X)
y = np.array(y)

# -----------------------------
# STEP 2: Train-Test Split
# -----------------------------

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42
)

# -----------------------------
# STEP 3: Train Model
# -----------------------------

model = RandomForestClassifier(n_estimators=100)
model.fit(X_train, y_train)

# -----------------------------
# STEP 4: Evaluate Model
# -----------------------------

y_pred = model.predict(X_test)
accuracy = accuracy_score(y_test, y_pred)

print("Model Accuracy:", accuracy)

# -----------------------------
# STEP 5: Save Model
# -----------------------------

joblib.dump(model, "model/ids_model.pkl")
print("Model saved successfully!")
