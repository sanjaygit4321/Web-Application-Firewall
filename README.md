# Web Application Firewall (WAF)

A lightweight, customizable firewall for filtering and blocking malicious HTTP requests.

This project provides a simple rule-based Web Application Firewall built in Python. It inspects incoming requests, checks them against a list of predefined patterns, and blocks suspicious activity before it reaches your application. The design is minimal, easy to understand, and perfect for learning or extending.

# Features

🔒 Rule-Based Filtering
Define your own detection rules using JSON patterns.

⚡ Real-Time Request Blocking
Suspicious inputs result in a clean 403 response.

🧩 Fully Customizable
Add new rules or modify the detection logic easily.

🖥️ Optional Frontend Support
Includes templates/ and static/ folders for UI expansion.

🪶 Lightweight & Beginner-Friendly
Simple architecture and clean code structure.


#  Project Structure

Web-Application-Firewall/
├── app.py
├── rules.json
├── LICENSE
├── static/
│   └── style.css
└── templates/
    └── index.html


# Installation

Clone the repository

git clone https://github.com/Sanjay7654/Web-Application-Firewall.git

cd Web-Application-Firewall

Install dependencies

pip install flask


# Running the WAF

Start the application:

python app.py

The WAF will now process incoming requests and block anything matching the rule patterns.


# How It Works

The firewall examines key parts of each request:

URL path

Query parameters

Form data

Headers

Each rule in rules.json contains:

{
  "id": "SQLI-001",
  "description": "Detects common SQL injection keywords",
  "pattern": "(union|select|insert|drop)"
}

If the request content matches the pattern, the WAF blocks it and returns a 403 Forbidden page.


# Customizing Rules

You can expand protection by adding new entries to rules.json.
Rules may include specific strings, keywords, or regular expressions.

Examples of rules you might add:

XSS payload filters

Directory traversal detection (../)

Command injection indicators (&&, ;, |)

Suspicious header values

The WAF reloads rules on startup, making modifications easy.

📊 Logging (optional extension)

You can extend the project to log:

Date/time

Matched rule

Request content

IP address

This helps monitor attacks or analyze common threat patterns.


# Use Cases

Learning how WAFs work internally

Demonstrating rule-based security filtering

Adding basic protection to test or demo apps

Creating your own custom security rule engine
