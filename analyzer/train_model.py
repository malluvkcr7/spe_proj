import numpy as np
from sklearn.ensemble import IsolationForest
import joblib
from features import calculate_entropy

MODEL_FILE = "security_model.pkl"

def get_dummy_features(url):
    length = len(url)
    specials = sum(1 for c in url if c in "<>;'\"%()-")
    entropy = calculate_entropy(url)
    keywords = 0 
    freq = 1
    return [length, specials, entropy, keywords, freq]

def train():
    print("🧠 AI Training: Building Behavioral Manifold...")

    # 1. Standard Safe URLs
    normal_urls = [
        "/index.html", "/login", "/style.css", "/scripts/main.js",
        "/api/balance", "/images/logo.png", "/contact-us", "/about",
        "/products?id=102", "/dashboard", "/user/profile"
    ]

    training_data = []

    # 2. Add Standard Data (Repeat 100 times)
    for _ in range(100): 
        for url in normal_urls:
            training_data.append(get_dummy_features(url))

    # --- FIX: THE GOLDEN RULE ---
    # We manually force 500 copies of the Root Page into the brain.
    # Features: [Length=1, Specials=0, Entropy=0, Keywords=0, Freq=1]
    root_page_features = [1, 0, 0.0, 0, 1]
    for _ in range(500):
        training_data.append(root_page_features)
    # -----------------------------

    X_train = np.array(training_data)

    # Train (Lower contamination slightly to stop false positives)
    clf = IsolationForest(n_estimators=100, contamination=0.01, random_state=42)
    clf.fit(X_train)

    joblib.dump(clf, MODEL_FILE)
    print(f"✅ Robust Model trained on {len(X_train)} legitimate samples.")

if __name__ == "__main__":
    train()