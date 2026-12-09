from flask import Flask, render_template, request

from detection.url_analyzer import analyze_url

from database.db import init_db, save_scan, get_recent_scans

app = Flask(__name__)

init_db()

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
            save_scan(result)

        else:
            error = analysis["error"]

    return render_template(
        "index.html",
        result=result,
        error=error,
        submitted_url=submitted_url,
        recent_scans=get_recent_scans(10)
    )

@app.route("/health")
def health():

    return {
        "status": "Phisguard is running"
    }

if __name__ == "__main__":
    app.run(debug=True)