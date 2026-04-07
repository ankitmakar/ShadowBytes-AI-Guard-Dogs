from flask import Flask, render_template, request
import pandas as pd
from model import load_and_prepare
from detection_rules import check_malicious
import os
import datetime
import plotly.express as px

app = Flask(__name__)
ALERTS_FILE = 'alerts.csv'

def save_alerts(alerts_df):
    if os.path.exists(ALERTS_FILE):
        alerts_df.to_csv(ALERTS_FILE, mode='a', header=False, index=False)
    else:
        alerts_df.to_csv(ALERTS_FILE, index=False)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/upload', methods=['POST'])
def upload():
    uploaded_file = request.files['file']
    if uploaded_file.filename == '':
        return "No file selected", 400
    path = 'dataset.csv'
    uploaded_file.save(path)

    df = load_and_prepare(path)

    alert_records = []
    for idx, row in df.iterrows():
        anomalies = []
        if row['anomaly'] == -1:
            anomalies.append('Anomalous behavior detected by model.')

        rule_alerts = check_malicious(row)
        anomalies.extend(rule_alerts)

        if anomalies:
            alert_record = {
                'timestamp': datetime.datetime.now(),
                'user_id': row.get('user_id', 'unknown'),
                'anomalies': '; '.join(anomalies),
                'anomaly_score': round(row.get('anomaly_score', 0), 4)
            }
            alert_records.append(alert_record)

    alerts_df = pd.DataFrame(alert_records)
    if not alerts_df.empty:
        save_alerts(alerts_df)

    suspicious_df = df[(df['anomaly'] == -1) | (df.apply(lambda r: len(check_malicious(r)) > 0, axis=1))]

    fig = px.scatter(df, x='data_transfer_MB', y='failed_logins',
                     color=df['anomaly'].map({1: 'Normal', -1: 'Suspicious'}),
                     hover_data=['user_id', 'anomaly_score'],
                     title='User Behavior Anomalies',
                     labels={'data_transfer_MB': 'Data Transfer (MB)', 'failed_logins': 'Failed Logins'})
    graph_html = fig.to_html(full_html=False)

    return render_template('result.html',
                           table=suspicious_df.to_html(classes='table table-striped', index=False),
                           graph_html=graph_html,
                           alert_count=len(alert_records))

@app.route('/manual_input', methods=['POST'])
def manual_input():
    form_data = {
        'user_id': request.form.get('user_id'),
        'login_time_hour': int(request.form.get('login_time_hour') or 0),
        'failed_logins': int(request.form.get('failed_logins') or 0),
        'data_transfer_MB': float(request.form.get('data_transfer_MB') or 0.0),
        'access_restricted_file': 'access_restricted_file' in request.form,
        'privilege_escalation': 'privilege_escalation' in request.form,
        'last_executed_command': request.form.get('last_executed_command', ''),
        'new_location': 'new_location' in request.form,
        'email_burst': int(request.form.get('email_burst') or 0),
        'malicious_email_link': 'malicious_email_link' in request.form
    }

    alerts = check_malicious(form_data)
    is_anomalous = len(alerts) > 0

    alert_message = alerts if alerts else ["No suspicious activity detected."]
    
    return render_template('manual_result.html',
                           user_data=form_data,
                           alerts=alert_message,
                           is_anomalous=is_anomalous)

if __name__ == '__main__':
    app.run(debug=True)
