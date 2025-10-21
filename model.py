import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest

def train_model(data):
    model = IsolationForest(contamination=0.05, random_state=42)
    model.fit(data)
    return model

def detect_anomalies(data, model):
    preds = model.predict(data)
    scores = model.decision_function(data)
    data['anomaly'] = preds
    data['anomaly_score'] = scores
    return data

def load_and_prepare(file_path):
    df = pd.read_csv(file_path)
    features = df.select_dtypes(include=[np.number])
    model = train_model(features)
    results = detect_anomalies(features.copy(), model)
    df['anomaly'] = results['anomaly']
    df['anomaly_score'] = results['anomaly_score']
    return df
