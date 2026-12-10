import base64
from datetime import datetime
from io import BytesIO
from flask import Flask, jsonify, render_template, request, send_file

from crypto_engine import decrypt_payload, encrypt_payload
from integrity import hash_bytes, verify_integrity

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 25 * 1024 * 1024  # 25 MB max upload

AUDIT_LOG: list[dict] = []


def log_event(action: str, detail: str, status: str = "SUCCESS") -> None:
    AUDIT_LOG.insert(0, {
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "action": action,
        "detail": detail,
        "status": status,
    })
    if len(AUDIT_LOG) > 50:
        AUDIT_LOG.pop()


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/encrypt", methods=["POST"])
def api_encrypt():
    key_k = request.form.get("key", "").strip()
    mode = request.form.get("mode", "file")

    if not key_k:
        return jsonify({"error": "Secret key (k) is required."}), 400

    try:
        if mode == "text":
            plain_text = request.form.get("text", "")
            if not plain_text:
                return jsonify({"error": "Please enter text to encrypt."}), 400
            encrypted_blob = encrypt_payload(
                plain_text.encode("utf-8"),
                key_k=key_k,
                item_type="text",
                filename="encrypted_text.txt",
            )
            log_event("ENCRYPT_TEXT", "Encrypted text payload into CryptoDrop format")
            return jsonify({
                "encrypted_text": base64.b64encode(encrypted_blob).decode("ascii"),
                "download_name": "secret_text.cdrop",
                "blob_b64": base64.b64encode(encrypted_blob).decode("ascii"),
            })

        uploaded = request.files.get("file")
        if not uploaded or not uploaded.filename:
            return jsonify({"error": "Please choose a file to encrypt."}), 400

        file_bytes = uploaded.read()
        encrypted_blob = encrypt_payload(
            file_bytes,
            key_k=key_k,
            item_type="file",
            filename=uploaded.filename,
        )
        out_name = f"{uploaded.filename}.cdrop"
        log_event("ENCRYPT_FILE", f"Encrypted '{uploaded.filename}' ({len(file_bytes)} bytes)")

        return send_file(
            BytesIO(encrypted_blob),
            as_attachment=True,
            download_name=out_name,
            mimetype="application/octet-stream",
        )
    except Exception as exc:
        log_event("ENCRYPT_ERROR", str(exc), status="FAILED")
        return jsonify({"error": str(exc)}), 400


@app.route("/api/decrypt", methods=["POST"])
def api_decrypt():
    key_k = request.form.get("key", "").strip()
    mode = request.form.get("mode", "file")

    if not key_k:
        return jsonify({"error": "Secret key (k) is required for decryption."}), 400

    try:
        if mode == "text":
            enc_text = request.form.get("encrypted_text", "").strip()
            if not enc_text:
                return jsonify({"error": "Please paste encrypted CryptoDrop text."}), 400
            blob = base64.b64decode(enc_text)
            plaintext, meta = decrypt_payload(blob, key_k=key_k)
            log_event("DECRYPT_TEXT", "Decrypted text payload successfully")
            return jsonify({"decrypted_text": plaintext.decode("utf-8", errors="replace"), "meta": meta})

        uploaded = request.files.get("file")
        if not uploaded or not uploaded.filename:
            return jsonify({"error": "Please upload a .cdrop file to decrypt."}), 400

        blob = uploaded.read()
        plaintext, meta = decrypt_payload(blob, key_k=key_k)
        restored_name = meta.get("filename") or "decrypted_output"
        log_event("DECRYPT_FILE", f"Decrypted '{uploaded.filename}' -> '{restored_name}'")

        return send_file(
            BytesIO(plaintext),
            as_attachment=True,
            download_name=restored_name,
            mimetype="application/octet-stream",
        )
    except Exception as exc:
        log_event("DECRYPT_FAILED", str(exc), status="FAILED")
        return jsonify({"error": str(exc)}), 400


@app.route("/api/hash", methods=["POST"])
def api_hash():
    algorithm = request.form.get("algorithm", "sha256")
    mode = request.form.get("mode", "file")

    try:
        if mode == "text":
            text = request.form.get("text", "")
            if not text:
                return jsonify({"error": "Enter text to generate hash."}), 400
            digest = hash_bytes(text.encode("utf-8"), algorithm=algorithm)
            log_event("HASH_TEXT", f"Generated {algorithm.upper()} hash for text")
            return jsonify({"algorithm": algorithm.upper(), "digest": digest})

        uploaded = request.files.get("file")
        if not uploaded or not uploaded.filename:
            return jsonify({"error": "Select a file to generate hash."}), 400

        data = uploaded.read()
        digest = hash_bytes(data, algorithm=algorithm)
        log_event("HASH_FILE", f"Generated {algorithm.upper()} hash for '{uploaded.filename}'")
        return jsonify({
            "filename": uploaded.filename,
            "size_bytes": len(data),
            "algorithm": algorithm.upper(),
            "digest": digest,
        })
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400


@app.route("/api/verify", methods=["POST"])
def api_verify():
    algorithm = request.form.get("algorithm", "sha256")
    expected_hash = request.form.get("expected_hash", "").strip()
    uploaded = request.files.get("file")

    if not uploaded or not uploaded.filename:
        return jsonify({"error": "Select a file to verify integrity."}), 400
    if not expected_hash:
        return jsonify({"error": "Provide the expected hash digest."}), 400

    data = uploaded.read()
    actual_hash = hash_bytes(data, algorithm=algorithm)
    is_valid = verify_integrity(data, expected_hash, algorithm=algorithm)
    log_event(
        "INTEGRITY_CHECK",
        f"Verified '{uploaded.filename}' ({algorithm.upper()})",
        status="PASSED" if is_valid else "TAMPERED",
    )
    return jsonify({
        "filename": uploaded.filename,
        "algorithm": algorithm.upper(),
        "valid": is_valid,
        "actual_hash": actual_hash,
        "expected_hash": expected_hash.lower(),
    })


@app.route("/api/logs", methods=["GET"])
def api_logs():
    return jsonify({"logs": AUDIT_LOG})


if __name__ == "__main__":
    app.run(debug=True, port=5000)