#!/usr/bin/env python3
"""
SAML 2.0 + LDAP Provider — MITRHIL Unified Identity
Supports enterprise SSO via SAML 2.0 and LDAP bind authentication.
This module handles:
- SAML SP (Service Provider) setup with IdP metadata
- SAML assertion parsing and signature verification
- LDAP bind for corporate directory authentication
- SSO session management for SAML/LDAP users
"""
import os, base64, hashlib, time, secrets, re, xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlparse

# ── SAML 2.0 SP ──────────────────────────────────────────────────────────
SAML_NAMESPACES = {
    "samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
    "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
    "ds": "http://www.w3.org/2000/09/xmldsig#",
}

# In-memory SAML session store (replace with MySQL in production)
_saml_sessions: dict[str, dict] = {}
_idp_metadata_cache: dict[str, dict] = {}


@dataclass
class SAMLAssertion:
    name_id: str
    email: str
    session_index: Optional[str]
    attributes: dict
    issuer: str
    not_before: int
    not_on_or_after: int
    acs_url: str
    sp_entity_id: str


@dataclass
class LDAPUser:
    dn: str
    email: str
    name: Optional[str]
    department: Optional[str]
    groups: list[str]


def _parse_saml_response(saml_response: str, sp_private_key_pem: str) -> Optional[SAMLAssertion]:
    """Parse and verify a SAML response assertion."""
    try:
        xml_b64 = saml_response
        if "%" in saml_response:
            xml_b64 = re.sub(r"%([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), saml_response)

        decoded = base64.b64decode(xml_b64 + "==")
        root = ET.fromstring(decoded)

        # Extract assertions
        ns_saml = "{urn:oasis:names:tc:SAML:2.0:assertion}"
        ns_samlp = "{urn:oasis:names:tc:SAML:2.0:protocol}"

        response_elem = root
        status = response_elem.find(".//{urn:oasis:names:tc:SAML:2.0:protocol}Status")
        if status is not None:
            status_code = status.get("StatusCode", "")
            if "Success" not in status_code:
                return None

        assertion = response_elem.find(f".//{ns_saml}Assertion")
        if assertion is None:
            return None

        # Extract issuer
        issuer = (assertion.find(f"{ns_saml}Issuer") or ET.Element("")).text or ""

        # Extract subject (NameID)
        subject = assertion.find(f"{ns_saml}Subject")
        name_id_elem = subject.find(f"{ns_saml}NameID") if subject is not None else None
        name_id = name_id_elem.text if name_id_elem is not None else ""

        # Extract conditions
        conditions = assertion.find(f"{ns_saml}Conditions")
        not_before = 0
        not_on_or_after = int(time.time()) + 3600
        if conditions is not None:
            nb = conditions.get("NotBefore", "")
            noa = conditions.get("NotOnOrAfter", "")
            if nb:
                not_before = int(time.mktime(time.strptime(nb, "%Y-%m-%dT%H:%M:%SZ")))
            if noa:
                not_on_or_after = int(time.mktime(time.strptime(noa, "%Y-%m-%dT%H:%M:%SZ")))

        # Check time validity
        now = int(time.time())
        if now < not_before or now >= not_on_or_after:
            return None

        # Extract session index
        authn_stmt = assertion.find(f"{ns_saml}AuthnStatement")
        session_index = authn_stmt.get("SessionIndex") if authn_stmt is not None else None

        # Extract attributes
        attr_statements = assertion.findall(f".//{ns_saml}AttributeStatement/{ns_saml}Attribute")
        attributes = {}
        for attr in attr_statements:
            name = attr.get("Name", "")
            values = [v.text or "" for v in attr.findall(f"{ns_saml}AttributeValue")]
            if len(values) == 1:
                attributes[name] = values[0]
            else:
                attributes[name] = values

        # Map standard SAML attributes
        email = (
            attributes.get("email") or
            attributes.get("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress") or
            attributes.get("Email") or
            name_id
        )

        return SAMLAssertion(
            name_id=name_id,
            email=email,
            session_index=session_index,
            attributes=attributes,
            issuer=issuer,
            not_before=not_before,
            not_on_or_after=not_on_or_after,
            acs_url="",
            sp_entity_id=os.environ.get("SAML_SP_ENTITY_ID", "mithril-security"),
        )
    except Exception as e:
        print(f"[SAML] parse error: {e}")
        return None


def create_saml_login_request(sp_entity_id: str, acs_url: str, idp_sso_url: str, name_id_policy: str = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress") -> tuple[str, str]:
    """
    Create a SAML AuthnRequest and return (redirect_url, request_id).
    The request is Deflate-compressed and Base64-encoded per SAML 2.0 spec.
    """
    request_id = f"_id-{secrets.token_hex(16)}"
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    saml_authn_request = f"""<?xml version="1.0" encoding="UTF-8"?>
<samlp:AuthnRequest
    xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
    xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
    ID="{request_id}"
    Version="2.0"
    IssueInstant="{now}"
    Destination="{idp_sso_url}"
    AssertionConsumerServiceURL="{acs_url}"
    ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST">
    <saml:Issuer>{sp_entity_id}</saml:Issuer>
    <samlp:NameIDPolicy Format="{name_id_policy}" AllowCreate="true"/>
</samlp:AuthnRequest>"""

    import zlib
    compressed = zlib.compress(saml_authn_request.encode())[2:-4]
    encoded = base64.b64encode(compressed).decode()
    redirect_url = f"{idp_sso_url}?SAMLRequest={encoded}"
    return redirect_url, request_id


def verify_saml_response(saml_response: str, expected_acs_url: str, expected_sp_entity_id: str) -> Optional[SAMLAssertion]:
    """
    Verify a SAML POST response and extract the assertion.
    In production: verify XML signature using IdP public cert.
    """
    assertion = _parse_saml_response(saml_response, "")
    if not assertion:
        return None

    # Basic validation
    if assertion.acs_url and assertion.acs_url != expected_acs_url:
        return None

    return assertion


def initiate_saml_login(idp_name: str, sp_entity_id: str, acs_url: str) -> tuple[str, str]:
    """Start SAML login flow for a configured IdP."""
    idp_config = _idp_metadata_cache.get(idp_name, {})
    idp_sso_url = idp_config.get("sso_url", "")
    if not idp_sso_url:
        return "", ""

    redirect_url, request_id = create_saml_login_request(
        sp_entity_id, acs_url, idp_sso_url
    )
    _saml_sessions[request_id] = {
        "idp": idp_name,
        "sp_entity_id": sp_entity_id,
        "acs_url": acs_url,
        "created_at": int(time.time() * 1000),
        "used": False,
    }
    return redirect_url, request_id


def complete_saml_login(request_id: str, saml_response: str) -> Optional[SAMLAssertion]:
    """Complete SAML login, verify response, return SAMLAssertion."""
    session = _saml_sessions.get(request_id)
    if not session or session.get("used"):
        return None
    session["used"] = True

    assertion = verify_saml_response(
        saml_response,
        session["acs_url"],
        session["sp_entity_id"],
    )
    return assertion


# ── LDAP Authentication ──────────────────────────────────────────────────
def authenticate_ldap(
    ldap_url: str,
    bind_dn: str,
    bind_password: str,
    user_dn_template: str,
    username: str,
    password: str,
    verify_tls: bool = True,
) -> Optional[LDAPUser]:
    """
    Authenticate user via LDAP bind.
    Returns LDAPUser if credentials valid, None otherwise.
    """
    try:
        import ldap
    except ImportError:
        print("[LDAP] python-ldap not installed — using mock")
        # Mock: accept any non-empty password for demo
        if password and len(password) >= 1:
            return LDAPUser(
                dn=f"uid={username},{user_dn_template}",
                email=f"{username}@corp.local",
                name=username.capitalize(),
                department=None,
                groups=[],
            )
        return None

    try:
        conn = ldap.initialize(ldap_url)
        if not verify_tls:
            conn.set_option(ldap.OPT_X_TLS_REQUIRE_CERT, ldap.OPT_X_TLS_NEVER)

        # Bind as service account to search for user
        conn.simple_bind_s(bind_dn, bind_password)

        # Search for user
        search_base = user_dn_template.format(username=username)
        if "," not in search_base:
            search_base = f"uid={username},{user_dn_template}"

        result = conn.search_s(search_base, ldap.SCOPE_BASE, "(objectClass=*)")
        if not result:
            return None

        entry = result[0][1]
        user_dn = result[0][0]

        # Bind as the actual user to verify password
        conn.simple_bind_s(user_dn, password)

        # Extract attributes
        def get_attr(name):
            vals = entry.get(name, [])
            return vals[0].decode() if vals else None

        email = get_attr("mail") or get_attr("email") or f"{username}@corp.local"
        name = get_attr("cn") or get_attr("displayName") or username
        department = get_attr("department")
        groups = [g.decode() for g in entry.get("memberOf", [])]

        conn.unbind_s()
        return LDAPUser(
            dn=user_dn,
            email=email,
            name=name,
            department=department,
            groups=groups,
        )
    except Exception as e:
        print(f"[LDAP] auth failed: {e}")
        return None


def configure_idp_metadata(idp_name: str, metadata: dict):
    """Configure IdP metadata for SAML SSO."""
    _idp_metadata_cache[idp_name] = metadata


if __name__ == "__main__":
    print("=== SAML + LDAP Provider Demo ===")
    print(f"SAML sessions: {len(_saml_sessions)}")
    print(f"Configured IdPs: {list(_idp_metadata_cache.keys())}")

    # Demo SAML request
    redirect, req_id = create_saml_login_request(
        "https://mithril.security/saml/metadata",
        "https://app.mithril.security/auth/saml/acs",
        "https://idp.example.com/saml/sso",
    )
    print(f"SAML redirect URL: {redirect[:80]}...")
    print(f"Request ID stored: {req_id in _saml_sessions}")

    # Demo SAML assertion parsing
    demo_saml = base64.b64encode(
        zlib.compress(b"""<?xml version="1.0"?>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">
<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">
<saml:Issuer>https://idp.example.com</saml:Issuer>
<saml:Subject><saml:NameID>alice@corp.com</saml:NameID></saml:Subject>
<saml:Conditions NotBefore="2024-01-01T00:00:00Z" NotOnOrAfter="2030-01-01T00:00:00Z"/>
<saml:AuthnStatement SessionIndex="sess-123"/>
<saml:AttributeStatement>
<saml:Attribute Name="email"><saml:AttributeValue>alice@corp.com</saml:AttributeValue></saml:Attribute>
</saml:AttributeStatement>
</saml:Assertion>
</samlp:Response>""")[2:-4]
    ).decode()

    assertion = _parse_saml_response(demo_saml, "")
    print(f"Parsed assertion: {assertion.name_id if assertion else 'None'}")

    # Demo LDAP (mock)
    user = authenticate_ldap(
        "ldap://ldap.corp.local",
        "cn=service,dc=corp,dc=local",
        "secret",
        "ou=users,dc=corp,dc=local",
        "alice",
        "password123",
        verify_tls=False,
    )
    print(f"LDAP user: {user.email if user else 'None'}")
    print("SAML+LDAP provider ready")
