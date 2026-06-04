// test.js — synthetic fixture with PLANTED, FAKE findings for verifying the analyzer.
// None of these credentials are real. Do not treat as live secrets.

// --- API keys / tokens (fake) ---
const AWS_KEY = "AKIAIOSFODNN7EXAMPLE";
const awsSecret = "aws_secret_access_key = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'";
const googleKey = "AIzaSyB1a2b3c4d5e6f7g8h9i0jABCDEFGHIJKL";
const ghToken = "ghp_0123456789abcdefghijABCDEFGHIJ012345";
const jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
const sendgrid = "SG.aBcDeFgHiJkLmNoPqRsTuV.aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789abcdefghij";

// --- other secrets (fake) ---
const dbUri = "mongodb+srv://admin:S3cr3tP4ss@cluster0.example.net/appdb";
const pkcs = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----";

// --- credentials (fake) ---
const config = { username: "svc_admin", password: "SuperSecret123!" };
const dbPassword = "P@ssw0rdProd2024";

// --- email ---
const contact = "security@acme-corp.io";

// --- API endpoints / params ---
fetch("/api/v1/users?id=123&token=abc");
axios.get("https://api.acme-corp.io/v2/orders?status=open");
$.ajax({ url: "/rest/admin/settings", method: "POST" });
const ws = "wss://realtime.acme-corp.io/socket";

// --- XSS sinks ---
function renderProfile(userInput) {
  document.getElementById("bio").innerHTML = userInput;        // innerHTML sink
  document.write("<div>" + location.hash + "</div>");          // document.write
}
function runUserCode() {
  eval(location.search.substring(1));                          // eval() with input
}
el.outerHTML = data.html;

// --- interesting comments ---
// TODO: remove hardcoded admin password before release
// FIXME: this endpoint has no auth check (SECURITY)
// debug: backdoor login enabled when ?dev=1
