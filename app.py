#PhishGuard - Main Application

from flask import Flask, render_template, request

from detection.url_analyzer import analyze_url
from detection.email_analyzer import analyze_email
from integrations.virustotal import check_url

from database.db import (
    init_db,
    save_scan,
    get_recent_scans,
    get_scan_summary
)

app = Flask(__name__)


#--------------------------------------------------------
#URL analysis
#--------------------------------------------------------

@app.route("/", methods=["GET", "POST"])
def home():

    result = None
    error = None
    submitted_url = ""

    if request.method == "POST":

        submitted_url = request.form.get("url", "")
        analysis = analyze_url(submitted_url)

        if analysis["valid"]:
            result = analysis

            #Check URL reputation using VirusTotal
            result["virustotal"] = check_url(submitted_url)

            save_scan(result, scan_type="URL")

        else:
            error = analysis["error"]

    return render_template(
        "index.html",
        result=result,
        error=error,
        submitted_url=submitted_url,
        recent_scans=get_recent_scans(10),
        summary=get_scan_summary()
    )

#--------------------------------------------------
#Email Analysis
#--------------------------------------------------

@app.route("/email", methods=["GET", "POST"])
def email_analysis():

    result = None
    error = None
    submitted_email = ""

    if request.method == "POST":
        submitted_email = request.form.get("email", "")
        anaysis = analyze_email(submitted_email)

        if anaysis["valid"]:
            result = anaysis

            #Check the first extracted URL Using VirusTotal
            if result.get("links"):
                first_url = result["links"][0]["url"]
                result["virustotal"] = check_url(first_url)
            else:
                result["virustotal"] = {
                    "status": "not_checked",
                    "message": "No URLs were found in this email."
                }
            save_scan(result, scan_type="EMAIL")

        else:
            error = anaysis["error"]

    return render_template(
        "email.html",
        result=result,
        error=error,
        submitted_email=submitted_email
    )


#-----------------------------------------------------
#Unified scan history
#-----------------------------------------------------

@app.route("/history")
def scan_history():

    return render_template(
        "history.html",
        scans=get_recent_scans(100),
        summary=get_scan_summary()
    )

#------------------------------------------------------
#Health Check
#------------------------------------------------------

@app.route("/health")
def health():

    return {
        "status": "Phisguard is running"
    }

#------------------------------------------------------
#Run application
#------------------------------------------------------

if __name__ == "__main__":

    init_db()

    app.run(
        debug=True,
        use_reloader=False
            )