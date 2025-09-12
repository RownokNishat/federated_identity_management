from flask import Flask, request, session, redirect, make_response, render_template_string
from datetime import datetime, timedelta
import base64, os, sys

app = Flask(__name__)
app.secret_key = "cse722_py_idp_secret"

# >>> IMPORTANT Cookie settings for localhost <<<
app.config.update(
    SESSION_COOKIE_NAME="cse722_idp_session",
    SESSION_COOKIE_DOMAIN="localhost",   # ensure same cookie across ports
    SESSION_COOKIE_SAMESITE="Lax",       # cookie sent on top-level redirects
    SESSION_COOKIE_SECURE=False,         # keep False on http://localhost
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=15)
)

LOGIN_PAGE = '''
<h2>Python IdP Login</h2>
<form method="post">
  <label>Username: <input name="username" required></label><br>
  <label>Password: <input type="password" name="password" required></label><br>
  <input type="hidden" name="next" value="{{ next or '' }}">
  <input type="hidden" name="RelayState" value="{{ relay or '' }}">
  <button type="submit">Login</button>
</form>
'''

def make_saml(issuer, audience, subject, recipient):
    now = datetime.utcnow()
    issue_instant = now.strftime("%Y-%m-%dT%H:%M:%SZ")
    noa = (now + timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%SZ")
    resp_id = "_py" + os.urandom(6).hex()
    assert_id = "_py" + os.urandom(6).hex()
    return f'''<?xml version="1.0" encoding="UTF-8"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{resp_id}" Version="2.0" IssueInstant="{issue_instant}" Destination="{recipient}">
  <saml:Issuer>{issuer}</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  <saml:Assertion ID="{assert_id}" Version="2.0" IssueInstant="{issue_instant}">
    <saml:Issuer>{issuer}</saml:Issuer>
    <saml:Subject>
      <saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified">{subject}</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData NotOnOrAfter="{noa}" Recipient="{recipient}"/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:Conditions NotBefore="{issue_instant}" NotOnOrAfter="{noa}">
      <saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction>
    </saml:Conditions>
    <saml:AuthnStatement AuthnInstant="{issue_instant}">
      <saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef></saml:AuthnContext>
    </saml:AuthnStatement>
    <saml:AttributeStatement>
      <saml:Attribute Name="email"><saml:AttributeValue>{subject}@example.com</saml:AttributeValue></saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>'''

def post_form_html(acs, saml_b64, relay):
    relay_html = f'<input type="hidden" name="RelayState" value="{relay}"/>' if relay else ""
    return f'''<html><body onload="document.forms[0].submit()">
    <form method="post" action="{acs}">
      <input type="hidden" name="SAMLResponse" value="{saml_b64}"/>
      {relay_html}
      <noscript><button type="submit">Continue</button></noscript>
    </form>
</body></html>'''

SPS = {
    "sp1": {"acs": "http://localhost:8101/acs", "aud": "http://localhost:8101/metadata"},
    "sp2": {"acs": "http://localhost:8102/acs", "aud": "http://localhost:8102/metadata"},
}

@app.get("/")
def root():
    return redirect("/login")

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template_string(LOGIN_PAGE, next=request.args.get("next"), relay=request.args.get("RelayState"))
    username = request.form.get("username")
    password = request.form.get("password")
    next_url = request.form.get("next") or "/"
    relay = request.form.get("RelayState", "")
    if username and password:
        session.permanent = True
        session["user"] = {"username": username}
        print(f"[IDP] LOGIN OK for {username}", file=sys.stderr)
        return redirect(next_url + (f"?RelayState={relay}" if relay else ""))
    return "Invalid", 401

@app.get("/whoami")
def whoami():
    return {"logged_in": bool(session.get("user")), "user": session.get("user")}, 200

@app.get("/sso/<sp>")
def sso(sp):
    if sp not in SPS:
        return ("Unknown SP", 404)
    relay = request.args.get("RelayState", "")
    print(f"[IDP] /sso/{sp} cookies={request.headers.get('Cookie')}", file=sys.stderr)
    if not session.get("user"):
        nxt = f"/sso/{sp}" + (f"?RelayState={relay}" if relay else "")
        print("[IDP] No session -> redirecting to /login", file=sys.stderr)
        return redirect(f"/login?next={nxt}" + (f"&RelayState={relay}" if relay else ""))

    user = session["user"]["username"]
    acs = SPS[sp]["acs"]
    saml_xml = make_saml(issuer="http://localhost:8000/metadata", audience=SPS[sp]["aud"], subject=user, recipient=acs)
    b64 = base64.b64encode(saml_xml.encode("utf-8")).decode("ascii")
    html = post_form_html(acs, b64, relay)
    print(f"[IDP] SSO for {user} -> POSTing to {acs}", file=sys.stderr)
    resp = make_response(html)
    resp.headers["Content-Type"] = "text/html"
    return resp

@app.get("/metadata")
def metadata():
    xml = '''<?xml version="1.0"?>
<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="http://localhost:8000/metadata">
  <IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="http://localhost:8000/sso/sp1"/>
    <SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="http://localhost:8000/sso/sp2"/>
  </IDPSSODescriptor>
</EntityDescriptor>'''
    return (xml, 200, {"Content-Type": "application/xml"})

if __name__ == "__main__":
    # bind to localhost to match cookie domain
    app.run(host="localhost", port=8000, debug=True)
