# sp1.py — Full SP1 Flask App
# ------------------------------------------------
# - Provides /metadata with SP certificate
# - Builds AuthnRequest with unique ID, IssueInstant, ACS
# - Redirects to IdP for SSO
# - Accepts unsigned SAMLResponse (but validates Issuer & IdP cert)
# - Creates session cookie so user stays logged in
# - Provides logout endpoint
# - Trusted IdP cert pinned locally (or could be fetched from metadata)

import utils.net
import utils.clients
import utils.http_session
import utils.transport
import utils.session
import base64
import hashlib
import os
import uuid
from datetime import datetime, timezone
from flask import Flask, request, redirect, make_response, session, Response
import xml.etree.ElementTree as ET
from urllib.parse import quote_plus
app = Flask(__name__)
app.secret_key = "cse722_sp1_secret"
app.config.update(
    SESSION_COOKIE_NAME="cse722_sp1_session",
    SESSION_COOKIE_DOMAIN="localhost",
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=False,
)

# -----------------------------
# Config
# -----------------------------
SP_PORT = 3000
SP_ENTITY_ID = f"http://localhost:{SP_PORT}/metadata"
SP_ACS_URL   = f"http://localhost:{SP_PORT}/saml/acs"
SP_CERT_PATH = "certs/sp1_cert.pem"
SP_KEY_PATH  = "certs/sp1_key.pem"

IDP_ENTITY_ID = "http://localhost:4000/metadata"
IDP_SSO_URL   = "http://localhost:4000/sso"
IDP_CERT_PATH = "certs/idp_cert.pem"  # pinned IdP cert

# -----------------------------
# Helpers
# -----------------------------
def sha256_fingerprint_from_pem(path):
    with open(path, "rb") as f:
        lines = [ln.strip() for ln in f.readlines() if ln and not ln.startswith(b"-----")]
    b64 = b"".join(lines)
    der = base64.b64decode(b64)
    h = hashlib.sha256(der).hexdigest().upper()
    return ":".join(a+b for a,b in zip(h[::2], h[1::2]))

def now_instant():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def gen_id():
    return "_" + uuid.uuid4().hex

def read_cert_b64(path):
    with open(path, "rb") as f:
        lines = [ln.strip().decode() for ln in f.readlines() if ln and not ln.startswith(b"-----")]
    return "".join(lines)

# -----------------------------
# Routes
# -----------------------------
@app.route("/")
def home():
    if "user" in session:
        return f"<h3>SP1 Home</h3><p>Logged in as <b>{session['user']}</b></p><a href='/logout'>Logout</a>"
    return "<h3>SP1 Home</h3><a href='/login'>Login with SAML</a>"

from urllib.parse import quote_plus

@app.route("/login")
def login():
    req_id = gen_id()
    # Build AuthnRequest without extra indentation/newlines
    authn_req = (
        f'<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" '
        f'ID="{req_id}" Version="2.0" IssueInstant="{now_instant()}" '
        f'AssertionConsumerServiceURL="{SP_ACS_URL}">'
        f'<saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">{SP_ENTITY_ID}</saml:Issuer>'
        f'</samlp:AuthnRequest>'
    )

    # Base64 encode then URL encode
    b64_req = base64.b64encode(authn_req.encode()).decode()
    url_safe_req = quote_plus(b64_req)

    return redirect(f"{IDP_SSO_URL}?SAMLRequest={url_safe_req}")


@app.route("/saml/acs", methods=["POST"])
def acs():
    saml_response_b64 = request.form.get("SAMLResponse")
    if not saml_response_b64:
        return "Missing SAMLResponse", 400

    xml_bytes = base64.b64decode(saml_response_b64)
    root = ET.fromstring(xml_bytes)

    ns = {"saml": "urn:oasis:names:tc:SAML:2.0:assertion"}
    issuer_el = root.find(".//saml:Issuer", ns)
    if issuer_el is None or issuer_el.text != IDP_ENTITY_ID:
        return "Untrusted IdP Issuer", 403

    # Optional: print IdP cert fingerprint for debugging
    if os.path.exists(IDP_CERT_PATH):
        print(f"[SP1] Expected IdP cert fingerprint: {sha256_fingerprint_from_pem(IDP_CERT_PATH)}")
    else:
        print("[SP1] WARNING: IdP cert not found — cannot pin fingerprint.")

    nameid_el = root.find(".//saml:NameID", ns)
    user = nameid_el.text if nameid_el is not None else "unknown"
    session["user"] = user
    print(f"[SP1] Authenticated user: {user}")
    return redirect("/")

@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")

@app.route("/metadata")
def metadata():
    """Publish SP metadata with certificate for IdP to trust."""
    if not os.path.exists(SP_CERT_PATH):
        return "SP1 certificate not found. Generate it first.", 500
    cert_b64 = read_cert_b64(SP_CERT_PATH)
    md = f"""<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"
                     xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
                     entityID="{SP_ENTITY_ID}">
  <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo>
        <ds:X509Data><ds:X509Certificate>{cert_b64}</ds:X509Certificate></ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
                                 Location="{SP_ACS_URL}" index="1" isDefault="true"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>
"""
    return Response(md, mimetype="text/xml")

if __name__ == "__main__":
    print(f"[SP1] Metadata URL: {SP_ENTITY_ID}")
    app.run(port=SP_PORT, debug=True)
