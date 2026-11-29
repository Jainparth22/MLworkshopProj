"""
Web page and JSON API. Stateless: no database, no history, no cookies.

Links are sent in the request body, never in the address, so they do not end up
in access logs.
"""
from flask import Flask, jsonify, render_template, request

from .model import check, load
from .urls import InvalidURL


def create_app():
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024
    load()  # fail at start-up if the model file is missing

    @app.after_request
    def security_headers(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; style-src 'self'; form-action 'self'; "
            "base-uri 'none'; frame-ancestors 'none'")
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.route("/", methods=["GET", "POST"])
    def index():
        link, result, error = "", None, None
        if request.method == "POST":
            link = request.form.get("url", "")
            try:
                result = check(link)
            except InvalidURL as problem:
                error = str(problem)
        return render_template("index.html", link=link, result=result, error=error), 400 if error else 200

    @app.post("/api/check")
    def api_check():
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or not isinstance(body.get("url"), str):
            return jsonify(error='Send JSON like {"url": "https://example.com"}.'), 400
        try:
            return jsonify(check(body["url"]))
        except InvalidURL as problem:
            return jsonify(error=str(problem)), 400

    @app.get("/health")
    def health():
        return jsonify(status="ok")

    return app
