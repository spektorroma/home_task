from email.parser import Parser
from keywords_and_domains import suspicious_keywords, short_domains, urgent_keywords
from datetime import datetime
import hmac, hashlib, base64, os, re, json
from flask import Flask, request, jsonify
import whois
import requests
import json
import re
import joblib

app = Flask(__name__)

def check_url_in_safe_Browse_api(url):
    """
    Checks a URL using Google Safe Browse API.
    Returns True if the URL is considered dangerous, False otherwise.
    """

    api_key = "AIzaSyCoKMPVMOGezdYPPu4oNSeDlTfXj0QxHgQ"

    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"

    headers = {'Content-Type': 'application/json'}
    
    payload = {
        "client": {"clientId": "upwind_task", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}]
        }
    }
    response = requests.post(endpoint, headers=headers, data=json.dumps(payload))
    
    # A 200 status code with a body means a threat was found
    return response.status_code == 200 and len(response.json().get('matches', [])) > 0


def is_suspicious(url):
    if any(keyword in url.lower() for keyword in suspicious_keywords):
        return True
        
    if url in short_domains:
        return True
        
    return False

def get_url_from_email (email):
    regex = r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\(\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
    return re.findall(regex, email)

def get_domains_from_email(email):
    regex = r'@([A-Za-z0-9.-]+)$'
    return re.findall(regex, email)

def get_domain_age(domain):
    try:
        w = whois.whois(domain)
        creation = w.creation_date
        if isinstance(creation, list):
            creation = creation[0]
        if not creation:
            return None
        return (datetime.now() - creation).days
    
    except Exception as e:
        print(f"WHOIS lookup failed for {domain}: {e}")
        return None
    
def checking_email_for_phishing(msg):
    
    text_all = " ".join([
        msg.get("subject", ""),
        msg.get("body_plain", ""),
        re.sub("<[^>]+>", " ", msg.get("body_html") or "")
    ]).lower()

    #links = msg.get("links", [])

    confidence_score = 0

    mail = msg.get("body_plain", "") + " " + msg.get("body_html", "")
    
    # Checking for misleading domains
    if "@" in msg.get("from", ""):
        sender_domain = msg["from"].split("@")[1]
        sender_domain_age = get_domain_age(sender_domain)
        if sender_domain_age is None or sender_domain_age < 30:
            confidence_score += 2

    in_email_domains = get_domains_from_email(mail)

    if in_email_domains:
        for domain in set(in_email_domains):
            domain_age = get_domain_age(domain)
            if domain_age is None or domain_age < 30:
                confidence_score += 2
                break

    # Checking for suspicious links
    urls = [u.get("href") for u in msg.get("links", []) if u.get("href")] or get_url_from_email(mail)
    for url in urls:
        if check_url_in_safe_Browse_api(url):
            confidence_score += 3 
        if is_suspicious(url):
            confidence_score += 2
            
    
    # Checking for urgent language
    #text_to_check = f"{msg['Subject']} {msg.get_payload()}".lower()
    for word in urgent_keywords:
        if word in text_all:
            confidence_score += 1
            break
    
    # Checking email for phishing using ML model
    # Load trained phishing detection model
    ml_model = joblib.load("phishing_model.pkl")
    vectorizer = joblib.load("vectorizer.pkl")

    features = vectorizer.transform([text_all])
    prediction = ml_model.predict(features)[0]
    confidence_score += prediction

    # Final classification
    classification = "safe"
    if confidence_score >= 3:
        classification = "phishing"
    elif confidence_score >= 1:
        classification = "suspicious"

    return classification

# Flask API

@app.route("/scan", methods=["POST"])
def scan():
    try:
        payload = request.get_json(force=True)
    except Exception:
        return jsonify({"error": "invalid json"}), 400

    classification = checking_email_for_phishing(payload)

    return jsonify({
        "classification": classification
    })

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080)

'''
raw_email_string = """From: sender@gmail.com
Subject: Test Email
Content-Type: text/plain; charset="utf-8"

This is the body of the email.
"""
'''
'''
ASAP!!!!!!
http://testsafebrowsing.appspot.com/apiv4/ANY_PLATFORM/MALWARE/URL/
gggg@gmailllllllllll.com
"""
'''
'''
parser = Parser()
msg = parser.parsestr(raw_email_string)

confidence_score = checking_email_for_phishing(msg)
print(confidence_score)
'''