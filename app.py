from flask import Flask, request, render_template, redirect, url_for
import json
import re
import datetime
import os

app = Flask(__name__)
RULES_FILE = "rules.json"
LOG_FILE = "logs.json"

def load_rules():
    try:
        with open(RULES_FILE, "r") as f:
            return json.load(f)
    except FileNotFoundError:
        return []

def save_rules(rules):
    with open(RULES_FILE, "w") as f:
        json.dump(rules, f, indent=4)

def log_request(user_input, status, reason=""):
    """Logs a request to a JSON file."""
    if not os.path.exists(LOG_FILE):
        with open(LOG_FILE, "w") as f:
            json.dump([], f)

    with open(LOG_FILE, "r+") as f:
        logs = json.load(f)
        new_log = {
            "timestamp": str(datetime.datetime.now()),
            "input": user_input,
            "status": status,
            "reason": reason
        }
        logs.append(new_log)
        f.seek(0)
        json.dump(logs, f, indent=4)

def is_malicious(input_text):
    rules = load_rules()
    for rule in rules:
        pattern = rule.get("pattern", "")
        if not pattern:
            continue
        
        if rule.get("type") == "regex":
            try:
                if re.search(pattern, input_text, re.IGNORECASE):
                    return True, rule.get("description", "Malicious content detected."), rule.get("severity", "Medium")
            except re.error:
                continue
        else:
            if pattern.lower() in input_text.lower():
                return True, rule.get("description", "Malicious content detected."), rule.get("severity", "Medium")
    return False, "", ""
@app.route("/clear_logs", methods=["POST"])
def clear_logs():
    if os.path.exists(LOG_FILE):
        os.remove(LOG_FILE)
    return redirect(url_for("index"))
@app.route("/", methods=["GET", "POST"])
def index():
    if request.method == "POST":
        user_input = request.form.get("user_input", "")
        is_blocked, reason, severity = is_malicious(user_input)
        
        if is_blocked:
            log_request(user_input, "Blocked", reason)
        else:
            log_request(user_input, "Allowed")
            
        # Implement the Post/Redirect/Get pattern
        return redirect(url_for("index"))
    
    # This part runs for all GET requests, including the one after the redirect
    alert = ""
    try:
        with open(LOG_FILE, "r") as f:
            logs = json.load(f)
            recent_logs = logs[-10:]
            recent_logs.reverse()
            # Update the alert based on the most recent log entry
            if recent_logs:
                last_log = recent_logs[0]
                if last_log['status'] == 'Blocked':
                    alert = f"⚠️ Malicious request blocked! Reason: {last_log['reason']}"
                else:
                    alert = "✅ Request allowed."
    except (FileNotFoundError, IndexError):
        recent_logs = []
        
    return render_template("index.html", alert=alert, logs=recent_logs)

@app.route("/manage", methods=["GET", "POST"])
def manage_rules():
    rules = load_rules()
    if request.method == "POST":
        if "new_pattern" in request.form:
            new_pattern = request.form["new_pattern"].strip()
            new_type = request.form.get("new_type", "keyword")
            new_description = request.form.get("new_description", "Custom Rule")
            new_severity = request.form.get("new_severity", "Low")
            
            if new_pattern:
                rules.append({
                    "pattern": new_pattern,
                    "type": new_type,
                    "description": new_description,
                    "severity": new_severity
                })
                save_rules(rules)
        elif "delete_pattern" in request.form:
            delete_pattern = request.form["delete_pattern"]
            rules = [r for r in rules if r["pattern"] != delete_pattern]
            save_rules(rules)
        return redirect(url_for("manage_rules"))
    return render_template("manage_rules.html", rules=rules)

if __name__ == "__main__":
    app.run(debug=True)