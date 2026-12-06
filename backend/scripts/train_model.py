"""Train the phishing classifier:  python -m scripts.train_model"""
import json

from app.ml.model import train_model

if __name__ == "__main__":
    print(json.dumps(train_model(save=True), indent=2))
