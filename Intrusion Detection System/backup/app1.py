from flask import Flask, request, render_template_string
import random
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier

# --------------------------------------------
# 1. GENERATE FAKE IDS DATASET INSIDE THE CODE
# --------------------------------------------

def generate_fake_ids_data(n=500):
    data = {
        "packet_size": [random.randint(40,1500) for _ in range(n)],
        "duration": [round(random.uniform(0.1, 4.0), 2) for _ in range(n)],
        "src_port": [random.randint(1000, 9999) for _ in range(n)],
        "dst_port": [random.choice([22,80,443,3306,8080,21]) for _ in range(n)],
        "failed_logins": [random.randint(0, 5) for _ in range(n)],
        "is_intrusion": []
    }

    for i in range(n):
        if (
            data["packet_size"][i] > 1200 or
            data["failed_logins"][i] >= 3 or
            data["dst_port"][i] in [22,3306,21] and data["duration"][i] > 2.5
        ):
            data["is_intrusion"].append(1)
        else:
            data["is_intrusion"].append(0)

    return pd.DataFrame(data)

df = generate_fake_ids_data()

X = df.drop("is_intrusion", axis=1)
y = df["is_intrusion"]

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

model = RandomForestClassifier(n_estimators=200)
model.fit(X_train, y_train)

accuracy = round(model.score(X_test, y_test) * 100, 2)

# --------------------------------------------
# 2. FLASK APP WITH EMBEDDED FRONTEND
# --------------------------------------------

app = Flask(__name__)

HTML_TEMPLATE = """
<!DOCTYPE html>
<html>
<head>
<title>Intrusion Detection System</title>
<style>
body { font-family: Arial; background: #f0f2f5; padding: 30px; }
.container { width: 600px; margin: auto; background: white; padding: 20px;
             border-radius: 10px; box-shadow: 0 0 10px #ccc; }
h1 { text-align:center; }
input, select {
    width:100%; padding:10px; margin:6px 0;
    border-radius:5px; border:1px solid #999;
}
button {
    width:100%; padding:10px; background:#007bff;
    color:white; border:none; border-radius:5px; cursor:pointer;
}
button:hover { background:#0056b3; }
.result {
    background:#e7f5e9; padding:10px; border-radius:5px;
    margin-top:15px; font-weight:bold;
}
.attack { background:#f8d7da; }
</style>
</head>
<body>
<div class="container">
<h1>Intrusion Detection System</h1>



<form method="POST" action="/predict">
    <label>Packet Size (40 - 1500):</label>
    <input type="number" name="packet_size" required>

    <label>Connection Duration (0.1 - 4s):</label>
    <input type="number" step="0.1" name="duration" required>

    <label>Source Port:</label>
    <input type="number" name="src_port" required>

    <label>Destination Port:</label>
    <select name="dst_port">
        <option value="80">80 (HTTP)</option>
        <option value="443">443 (HTTPS)</option>
        <option value="22">22 (SSH)</option>
        <option value="3306">3306 (MySQL)</option>
        <option value="21">21 (FTP)</option>
        <option value="8080">8080</option>
    </select>

    <label>Failed Login Attempts:</label>
    <input type="number" name="failed_logins" required>

    <button type="submit">Detect</button>
</form>

{% if result %}
<div class="result {{color}}">
Result: {{result}}
</div>
{% endif %}
</div>
</body>
</html>
"""


# --------------------------------------------
# 3. ROUTES
# --------------------------------------------

@app.route("/", methods=["GET"])
def home():
    return render_template_string(HTML_TEMPLATE, acc=accuracy)


@app.route("/predict", methods=["POST"])
def predict():
    # collect inputs
    inp = {
        "packet_size": int(request.form["packet_size"]),
        "duration": float(request.form["duration"]),
        "src_port": int(request.form["src_port"]),
        "dst_port": int(request.form["dst_port"]),
        "failed_logins": int(request.form["failed_logins"]),
    }

    df_inp = pd.DataFrame([inp])
    prediction = model.predict(df_inp)[0]

    if prediction == 1:
        result = "⚠️ Intrusion Detected"
        color = "attack"
    else:
        result = "✔ Normal Traffic"
        color = ""

    return render_template_string(
        HTML_TEMPLATE, acc=accuracy, result=result, color=color
    )


# --------------------------------------------
# 4. RUN APP
# --------------------------------------------

if __name__ == "__main__":
    print("IDS App Running → http://127.0.0.1:5000")
    app.run(debug=True)
