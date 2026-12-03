module.exports = [
  { name: "AWS Access Key", re: /AKIA[0-9A-Z]{16}/g },
  { name: "AWS Secret", re: /aws_secret_access_key\s*[=:]\s*['"]?([A-Za-z0-9/+=]{40})/gi },
  { name: "Private Key", re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
  { name: "Google API Key", re: /AIza[0-9A-Za-z\-_]{35}/g },
  { name: "Stripe Live Key", re: /sk_live_[0-9a-zA-Z]{24,}/g },
  { name: "Slack Token", re: /xox[baprs]-[0-9A-Za-z\-]{10,}/g },
  { name: "GitHub Token", re: /gh[pousr]_[0-9A-Za-z]{36,}/g },
  { name: "JWT", re: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g },
  { name: "DB URL", re: /(?:mysql|postgres|mongodb(?:\+srv)?|redis):\/\/[^\s"'<>]+/gi },
  { name: "Password Assignment", re: /(?:password|passwd|pwd)\s*[=:]\s*['"]?([^\s'";,]{4,})/gi },
  { name: "API Key Assignment", re: /(?:api[_-]?key|apikey|secret[_-]?key)\s*[=:]\s*['"]?([A-Za-z0-9\-_]{12,})/gi },
  { name: "Bearer Token", re: /bearer\s+[A-Za-z0-9\-_.]{16,}/gi },
  { name: "Email", re: /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g },
  { name: "IBAN", re: /\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b/g },
  { name: "Phone", re: /\+\d{1,3}[\s-]?\d{6,14}/g }
];
