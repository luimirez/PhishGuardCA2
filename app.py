from flask import Flask, render_template, request

from detection.url_analyzer import analyze_url

app = Flask(__name__)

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

        else:
            error = analysis["error"]

    return render_template(
        "index.html",
        result=result,
        error=error,
        submitted_url=submitted_url
    )

@app.route("/health")
def health():

    return {
        "status": "Phisguard is running"
    }

if __name__ == "__main__":
    app.run(debug=True)