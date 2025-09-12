
from flask import Flask, session, redirect, request, render_template_string, url_for
import base64, json

PORT = int(__import__("os").environ.get("PORT", "8101"))
IDP_ENTRY = "http://localhost:8000/sso/sp1"  # IdP endpoint dedicated for this SP

app = Flask(__name__)
app.secret_key = "cse722_py_sp_secret_" + str(PORT)

HOME = '''
<h2>Python SP on port {{port}}</h2>
<p>This is the home page. Click to access a protected service.</p>
<a href="/choose-idp">Service {{svc}}</a>
'''

CHOOSE = '''
<h3>Choose your Identity Provider</h3>
<form method="GET" action="/login">
  <button type="submit">Use idp1 ({{idp}})</button>
</form>
'''

SERVICE = '''
<h2>Protected Service</h2>
<p>You are authenticated. Parsed SAML payload:</p>
<pre>{{ payload }}</pre>
<a href="/">Back</a>
'''

@app.get("/")
def home():
    return render_template_string(HOME, port=PORT, svc=1)

def is_auth():
    return session.get("saml")

@app.get("/choose-idp")
def choose():
    if is_auth():
        return redirect("/service")
    return render_template_string(CHOOSE, idp=IDP_ENTRY)

@app.get("/login")
def login():
    # Initiate login by redirecting to IdP (no real AuthnRequest here for simplicity)
    # Add RelayState so IdP can bounce it back if you want state
    return redirect(IDP_ENTRY)

@app.post("/acs")
def acs():
    # Receive SAMLResponse (base64), decode XML, store minimal info in session.
    saml_b64 = request.form.get("SAMLResponse")
    if not saml_b64:
        return ("Missing SAMLResponse", 400)
    try:
        xml = base64.b64decode(saml_b64.encode("ascii")).decode("utf-8")
    except Exception as e:
        return (f"Bad base64: {e}", 400)
    session["saml"] = xml
    return redirect("/service")

@app.get("/service")
def service():
    if not is_auth():
        return redirect("/choose-idp")
    payload = session["saml"]
    return render_template_string(SERVICE, payload=payload)

@app.get("/metadata")
def metadata():
    xml = f'''<?xml version="1.0"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="http://localhost:{PORT}/metadata">
  <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="http://localhost:{PORT}/acs" index="1" isDefault="true"/>
  </SPSSODescriptor>
</EntityDescriptor>'''
    return (xml, 200, {"Content-Type": "application/xml"})

@app.get("/logout")
def logout():
    session.clear()
    return redirect("/")

if __name__ == "__main__":
    app.run(port=PORT, debug=True)
