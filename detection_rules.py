def check_malicious(row):
    alerts = []

    if row.get('failed_logins', 0) > 5:
        alerts.append('Multiple failed login attempts detected.')

    if row.get('login_time_hour', 12) < 8 or row.get('login_time_hour', 12) > 18:
        alerts.append('Login during unusual hours.')

    if row.get('data_transfer_MB', 0) > 500:
        alerts.append('Large data transfer activity.')

    if row.get('access_restricted_file', False):
        alerts.append('Access to restricted file detected.')

    if row.get('privilege_escalation', False):
        alerts.append('Privilege escalation detected.')

    suspicious_cmds = ['powershell', 'wget', 'curl', 'net user', 'rm -rf']
    command = str(row.get('last_executed_command', '')).lower()
    if any(cmd in command for cmd in suspicious_cmds):
        alerts.append('Suspicious command execution detected.')

    if row.get('new_location', False):
        alerts.append('Login from new or unrecognized location.')

    if row.get('email_burst', 0) > 10 and row.get('malicious_email_link', False):
        alerts.append('Abnormal email activity with malicious link.')

    return alerts
