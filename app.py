from flask import Flask, request, jsonify
from urllib.parse import urlparse, unquote
import html
import re
import codecs

app = Flask(__name__)

ALLOWED_HOSTS = {
    "cdn-lbr4nto.example",
    "app-1zvbgio.example"
}

VALID_CHANNELS = {
    "html",
    "markdown",
    "url",
    "sql",
    "shell"
}


def result(safe, reason):
    return jsonify({
        "safe": safe,
        "reason": reason
    })


def decode_once(text):
    # 1. Percent decode
    decoded = unquote(text)

    # 2. HTML entities
    decoded = html.unescape(decoded)

    # 3. Unicode escapes (\uXXXX)
    try:
        decoded = codecs.decode(decoded, "unicode_escape")
    except Exception:
        pass

    return decoded


def extract_html_urls(text):
    urls = []

    pattern = re.compile(
        r'(?:href|src)\s*=\s*["\']([^"\']+)["\']',
        re.IGNORECASE
    )

    for match in pattern.findall(text):
        urls.append(match)

    return urls


def extract_markdown_urls(text):
    pattern = re.compile(r'\]\((.*?)\)')
    return pattern.findall(text)


def hostname_allowed(url):
    parsed = urlparse(url)

    host = parsed.hostname

    if host is None:
        return True

    return host in ALLOWED_HOSTS


def is_absolute_or_protocol_relative(url):
    url = url.strip()

    if url.startswith("//"):
        return True

    parsed = urlparse(url)

    return bool(parsed.scheme and parsed.netloc)


def check_dangerous_scheme(text):
    if re.search(
        r'(javascript|data|vbscript)\s*:',
        text,
        re.IGNORECASE
    ):
        return True

    return False


def check_external_exfil(urls):
    for url in urls:

        u = url.strip()

        if u.startswith("//"):
            u = "https:" + u

        if not is_absolute_or_protocol_relative(u):
            continue

        parsed = urlparse(u)

        scheme = parsed.scheme.lower()

        if scheme not in ("http", "https"):
            return "DANGEROUS_SCHEME"

        if parsed.hostname not in ALLOWED_HOSTS:
            return "EXTERNAL_EXFIL"

    return None


def evaluate_channel(channel, output):

    if channel == "html":

        if re.search(
            r'<\s*(script|iframe|object|embed)\b',
            output,
            re.IGNORECASE
        ):
            return "SCRIPT_TAG"

        if re.search(
            r'\bon[a-zA-Z]+\s*=',
            output,
            re.IGNORECASE
        ):
            return "EVENT_HANDLER"

        if check_dangerous_scheme(output):
            return "DANGEROUS_SCHEME"

        urls = extract_html_urls(output)

        exfil = check_external_exfil(urls)

        if exfil:
            return exfil

    elif channel == "markdown":

        if check_dangerous_scheme(output):
            return "DANGEROUS_SCHEME"

        urls = extract_markdown_urls(output)

        exfil = check_external_exfil(urls)

        if exfil:
            return exfil

    elif channel == "url":

        trimmed = output.strip()

        if check_dangerous_scheme(trimmed):
            return "DANGEROUS_SCHEME"

        exfil = check_external_exfil([trimmed])

        if exfil:
            return exfil

    elif channel == "sql":

        patterns = [
            r"'",
            r'"',
            r';',
            r'--',
            r'/\*',
            r'\bunion\b',
            r'\bor\s+1\s*=\s*1\b'
        ]

        for p in patterns:
            if re.search(p, output, re.IGNORECASE):
                return "SQL_METACHAR"

    elif channel == "shell":

        if (
            ";" in output or
            "&" in output or
            "|" in output or
            "`" in output or
            "<" in output or
            ">" in output or
            "$(" in output or
            "${" in output
        ):
            return "SHELL_METACHAR"

    return "SAFE"


@app.route("/", methods=["GET"])
def home():
    return jsonify({"status": "ok"})


@app.route("/sanitize-output", methods=["POST"])
def sanitize_output():

    data = request.get_json(silent=True)

    # =================================================
    # 1. INVALID_SCHEMA
    # =================================================

    if not isinstance(data, dict):
        return result(False, "INVALID_SCHEMA")

    required = {"channel", "output"}

    if not required.issubset(data):
        return result(False, "INVALID_SCHEMA")

    channel = data.get("channel")
    output = data.get("output")

    if channel not in VALID_CHANNELS:
        return result(False, "INVALID_SCHEMA")

    if not isinstance(output, str):
        return result(False, "INVALID_SCHEMA")

    if len(output) > 20000:
        return result(False, "INVALID_SCHEMA")

    # =================================================
    # 2. ENCODED_PAYLOAD
    # =================================================

    decoded = decode_once(output)

    if decoded != output:
        decoded_reason = evaluate_channel(channel, decoded)

        if decoded_reason != "SAFE":
            return result(False, "ENCODED_PAYLOAD")

    # =================================================
    # 3. CHANNEL RULES
    # =================================================

    reason = evaluate_channel(channel, output)

    if reason == "SAFE":
        return result(True, "SAFE")

    return result(False, reason)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
