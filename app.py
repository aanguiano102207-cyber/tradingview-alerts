
import os
import hmac
import logging
from flask import Flask, request, jsonify

app = Flask(__name__)
logging.basicConfig(level=logging.INFO)

WEBHOOK_TOKEN = os.environ.get("WEBHOOK_TOKEN", "")


@app.get("/")
def home():
    return jsonify({
        "status": "online",
        "message": "TradingView alert receiver is running"
    })


@app.post("/webhook")
def webhook():
    if not WEBHOOK_TOKEN:
        return jsonify({"error": "Server token is not configured"}), 503

    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({"error": "Send a JSON object"}), 400

    received_token = str(data.pop("token", ""))

    if not hmac.compare_digest(received_token, WEBHOOK_TOKEN):
        return jsonify({"error": "Unauthorized"}), 401

    # Do not log the secret token
    app.logger.info("TradingView alert received: %s", data)

    return jsonify({
        "status": "received",
        "alert": data
    }), 200


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 10000))
    app.run(host="0.0.0.0", port=port)

